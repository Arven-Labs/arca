//! Corpo do manifest (depois de decifrado): o estado completo do Vault num instante
//! (`SPEC-TECNICA.md` §5.3). Vem de fora, então só se constrói a partir de bytes por
//! `Manifest::from_slice`, que valida tudo.

use crate::apply::is_reserved_name;
use crate::crypto::{EpochKeys, Sealed};
use crate::error::Error;
use crate::object::{hex_digit, ObjectKind};
use crate::{open, seal, FORMAT_VERSION};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fmt;
use std::str::FromStr;
use unicode_normalization::is_nfc;
use zeroize::Zeroizing;

#[cfg(test)]
thread_local! {
    /// Quantas vezes `Manifest::open` rodou nesta thread (só teste, P-45 (1b)): o contador mora
    /// no ponto da abertura, então conta qualquer caminho que a chame (com cache ou sem).
    static OPEN_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Quantas vezes `Manifest::open` rodou nesta thread (só teste, P-45 (1b)).
#[cfg(test)]
pub(crate) fn open_count() -> usize {
    OPEN_COUNT.with(|count| count.get())
}

/// Teto de arquivos por manifest. Palpite a revisar na Fase 3/4.
pub const MAX_FILES: usize = 100_000;
/// Texto do erro quando o manifest tem mais de `MAX_FILES` entradas (`validate`, `ensure_fits` e a
/// recusa do passo 2b de `build_snapshot`, via `ensure_file_count`).
pub(crate) const TOO_MANY_FILES: &str = "too many files";

/// A regra de contagem, em uma função só: o `validate`, o `ensure_fits` e a recusa de
/// `build_snapshot` (usado por `snapshot` e `begin_epoch`) logo depois do scan, antes da 1ª
/// passada de leitura, a usam, com o mesmo erro e o mesmo texto.
pub(crate) fn ensure_file_count(count: usize) -> Result<(), Error> {
    if count > MAX_FILES {
        return Err(Error::InvalidManifest(TOO_MANY_FILES));
    }
    Ok(())
}

/// Teto do JSON decifrado, em bytes. Palpite a revisar na Fase 3/4.
pub const MAX_MANIFEST_JSON_BYTES: usize = 64 * 1024 * 1024;
/// Texto do erro de `to_vec` (e portanto de `seal`) quando o JSON passaria de
/// `MAX_MANIFEST_JSON_BYTES`. O erro é fixo e não repete o caminho de nenhum arquivo. Diz a causa
/// e o que a pessoa pode fazer, porque o Warden mostra este texto a cada ciclo até ela agir.
pub(crate) const MANIFEST_TOO_LARGE_TO_WRITE: &str = "too large: this vault has more files or longer relative paths than one manifest can hold; remove files or use shorter relative paths";
/// Texto do mesmo erro quando quem estoura é a FUSÃO de duas pontas (`merge`): apagar arquivos
/// aqui não resolve (o `merge` só une os manifests das pontas e o Warden não tira snapshot com
/// 2 pontas), então o texto não promete essa saída. Arca#470, achado do auditor e do revisor.
pub(crate) const MERGED_MANIFEST_TOO_LARGE: &str = "too large: the merged manifest would exceed what one manifest can hold; this needs a smaller vault on one of the devices";
/// Teto do caminho inteiro, em bytes.
pub const MAX_PATH_BYTES: usize = 4096;
/// Teto de um componente do caminho, em bytes.
pub const MAX_COMPONENT_BYTES: usize = 255;
/// Teto do nome do dispositivo, em bytes.
pub const MAX_DEVICE_BYTES: usize = 64;

/// Hash de 32 bytes, escrito no JSON como 64 hex minúsculos.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Hash32(pub [u8; 32]);

impl fmt::Display for Hash32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl FromStr for Hash32 {
    type Err = Error;

    /// Exatamente 64 dígitos hexadecimais minúsculos.
    fn from_str(s: &str) -> Result<Self, Error> {
        const BAD: Error = Error::InvalidManifest("invalid hash");
        let hex = s.as_bytes();
        if hex.len() != 64 {
            return Err(BAD);
        }
        let mut out = [0u8; 32];
        let (pairs, _) = hex.as_chunks::<2>();
        for (byte, [hi, lo]) in out.iter_mut().zip(pairs) {
            let digit = |c: u8| hex_digit(c).map_err(|_| BAD);
            *byte = (digit(*hi)? << 4) | digit(*lo)?;
        }
        Ok(Hash32(out))
    }
}

impl Serialize for Hash32 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Hash32 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = <&str>::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// Classe de uma entrada (ADR 0010).
///
/// A ordem de declaração (`Vault < Config < Secret`) é a ordem das entradas no manifest e,
/// portanto, parte do formato.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Class {
    Vault,
    Config,
    Secret,
}

/// O que o `Debug` mostra no lugar do nome de um arquivo da classe `secret` (P-46 3): o nome de
/// um arquivo secreto (`oauth/token-github.json`) é sensível e não deve cair num log por um
/// `{:?}` esquecido. `vault` e `config` mostram o caminho, para o `Debug` seguir útil.
///
/// O mesmo vale para o hash do texto claro de `secret` (sem sal, permite chute offline): o
/// `sha256` do `FileEntry` e o `sha_prefix` (8 bytes dele) de `LoserCopy` e `KeptOriginal`.
///
/// **Só vale para estes tipos:** `FileEntry` (e o `Manifest`), `Conflict`, `LoserCopy`,
/// `KeptOriginal`, `Candidate`, `Skipped` (e o `Scan`, o `Snapshot`). Seguem mostrando, por
/// `derive(Debug)`, caminho de arquivo `secret` e, no nome `.conflito-*` ou `.arca-kept-*`, o
/// prefixo de 16 hex do `sha256`: `ClearReport` (`skipped`) e `Recovered.kept` (`PathBuf` sem a
/// classe ao lado) e, dentro do crate, `journal::Entry` (com o `sha256` inteiro). O hash do bloco
/// cifrado (`blob`) continua visível: é o nome do objeto no armazenamento.
pub(crate) const REDACTED: &str = "<redacted>";

/// O caminho como o `Debug` o mostra: `<redacted>` para a classe `secret`.
pub(crate) fn shown_path(class: Class, path: &str) -> &str {
    if class == Class::Secret {
        REDACTED
    } else {
        path
    }
}

/// Um arquivo do Vault no manifest. O `Debug` não mostra o caminho de entrada `secret`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileEntry {
    /// Relativo à raiz da classe, separador `/`, NFC (ver `validate_path`). **Quem mostra este
    /// nome a uma pessoa deve sanitizá-lo:** um manifest gravado antes da regra do P-42b (ou por
    /// outro dispositivo) continua abrindo com caracteres de formatação que enganam a leitura
    /// (`validate_path_shape` não os recusa); eles nunca viram arquivo em disco (`apply` e
    /// `restore` pulam a entrada), mas aparecem aqui.
    pub path: String,
    pub class: Class,
    /// Id (hash dos bytes cifrados) do blob com o conteúdo.
    pub blob: Hash32,
    /// Tamanho do texto claro, em bytes.
    pub size: u64,
    /// SHA-256 do texto claro (detecção de mudança local).
    pub sha256: Hash32,
}

impl fmt::Debug for FileEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // sem `..`: um campo novo na struct é erro de compilação aqui, não omissão calada
        let FileEntry {
            path,
            class,
            blob,
            size,
            sha256,
        } = self;
        // o `sha256` é o hash sem sal do texto claro: em `secret` permite chute offline
        let sha256: &dyn fmt::Debug = if *class == Class::Secret {
            &REDACTED
        } else {
            sha256
        };
        f.debug_struct("FileEntry")
            .field("path", &shown_path(*class, path))
            .field("class", class)
            .field("blob", blob)
            .field("size", size)
            .field("sha256", sha256)
            .finish()
    }
}

/// Estado completo do Vault num instante.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub format_version: u16,
    pub key_epoch: u32,
    /// Id do manifest que este dispositivo tinha como cabeça ao criar este (ADR 0005).
    #[serde(deserialize_with = "required_option")]
    pub base_version: Option<Hash32>,
    /// Só em manifest de fusão: as pontas incorporadas (ADR 0009). Vazio some do JSON.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub merged_from: Vec<Hash32>,
    pub counter: u64,
    pub device: String,
    /// Milissegundos Unix (UTC). Quem chama (`snapshot`, `merge`, `begin_epoch`) passa
    /// milissegundos; o desempate de conflito compara `(created_at, id)`.
    pub created_at: u64,
    /// Em ordem estrita crescente de `path` (bytes).
    pub files: Vec<FileEntry>,
}

/// Valida um `path` **novo** (scan, cópia de conflito, diário, gravação em disco): a forma de
/// `validate_path_shape` mais a recusa dos caracteres de formatação que enganam a leitura
/// (P-42b). Os motivos são fixos e não repetem o caminho.
pub fn validate_path(path: &str) -> Result<(), Error> {
    check_path(path, true)
}

/// Valida um `path` que **já está** num manifest (`Manifest::validate`): tudo de `validate_path`
/// menos a checagem Cf. Um manifest gravado antes dessa regra continua abrindo, sendo fundido e
/// selado de novo; o nome só é recusado onde nasce ou onde vira arquivo (P-42b, etapa 2).
pub(crate) fn validate_path_shape(path: &str) -> Result<(), Error> {
    check_path(path, false)
}

fn check_path(path: &str, reject_format_chars: bool) -> Result<(), Error> {
    if path.is_empty() {
        return Err(Error::InvalidPath("empty"));
    }
    if path.len() > MAX_PATH_BYTES {
        return Err(Error::InvalidPath("too long"));
    }
    if path.chars().any(is_forbidden_char) {
        return Err(Error::InvalidPath("forbidden character"));
    }
    if reject_format_chars && path.chars().any(is_spoofing_format_char) {
        return Err(Error::InvalidPath("format character"));
    }
    if !is_nfc(path) {
        return Err(Error::InvalidPath("not in Unicode NFC"));
    }
    // `/` inicial ou final e `//` aparecem como componente vazio.
    for component in path.split('/') {
        validate_component(component)?;
    }
    Ok(())
}

/// Controles (inclui NUL, quebra de linha, DEL e C1), `\` e os caracteres que o Windows proíbe.
/// Uma regra só, para `check_path` e `PathPrefix` não divergirem.
fn is_forbidden_char(c: char) -> bool {
    c.is_control() || matches!(c, '\\' | ':' | '<' | '>' | '"' | '|' | '?' | '*')
}

/// O que `validate_path` já sabe de uma PASTA (P-45 3): o scan valida cada componente de pasta uma
/// vez, ao descer, e por arquivo só o nome, em vez de varrer o caminho inteiro (~3 KB em árvore
/// funda) para cada arquivo. O resultado e o MOTIVO de `check` são os de `validate_path` sobre o
/// caminho inteiro, e por isso o estado guarda a falha de cada FASE, não um `bool`: `check_path`
/// devolve o motivo da primeira fase que falha (proibido, formatação, NFC, componentes), olhando o
/// caminho todo, então uma pasta NFD com um arquivo `a:b` dá "forbidden character".
///
/// Separar em `/` não muda o NFC: `/` é starter (ccc 0) e não compõe com vizinho, então nenhum
/// grupo de composição cruza a fronteira. O argumento vem das tabelas Unicode (o `/` não está em
/// nenhuma decomposição canônica); os testes o EXERCEM, não o provam: a tabela de equivalência tem
/// pares que só compõem sem o `/`, e um teste confere todos os escalares contra `is_nfc`.
///
/// **Contrato (só o scan o cumpre):** `name` e `component` são UM nome de entrada de pasta, sem
/// `/` (`debug_assert!`; o scan também nunca os passa vazios). Com um caminho no lugar, `check`
/// aceitaria `x/CON`, que `validate_path` recusa.
///
/// **Acoplamento com `check_path`:** a regra existe nas duas, e nada garante que andem juntas. Uma
/// fase nova em `check_path` tem de entrar aqui à mão. A rede é parcial: nos testes UNITÁRIOS o
/// `scan` confere cada arquivo que varre contra `validate_path` (`cfg(test)`), então a falta só
/// aparece se algum teste varrer um arquivo que a fase nova recusa; os testes de `tests/` compilam
/// a lib sem `cfg(test)` e não passam por essa conferência.
#[derive(Clone, Debug)]
pub(crate) struct PathPrefix {
    forbidden: bool,
    format_char: bool,
    not_nfc: bool,
    /// Motivo do PRIMEIRO componente de pasta que `validate_component` recusa.
    component: Option<&'static str>,
}

impl PathPrefix {
    /// A raiz da classe: nada a validar.
    pub(crate) fn root() -> Self {
        Self {
            forbidden: false,
            format_char: false,
            not_nfc: false,
            component: None,
        }
    }

    /// A pasta `component` dentro desta: herda tudo o que esta já falhava e soma só o componente.
    pub(crate) fn child(&self, component: &str) -> Self {
        debug_assert!(!component.contains('/'), "um componente, não um caminho");
        Self {
            forbidden: self.forbidden || component.chars().any(is_forbidden_char),
            format_char: self.format_char || component.chars().any(is_spoofing_format_char),
            not_nfc: self.not_nfc || !is_nfc(component),
            component: self
                .component
                .or_else(|| match validate_component(component) {
                    Err(Error::InvalidPath(reason)) => Some(reason),
                    _ => None,
                }),
        }
    }

    /// `validate_path(rel)`, onde `rel` é o caminho inteiro (pasta, `/` e `name`) e `name` é o
    /// último componente. O tamanho de `rel` vem do próprio texto, para não haver um número solto
    /// que o chamador possa errar.
    pub(crate) fn check(&self, rel: &str, name: &str) -> Result<(), Error> {
        debug_assert!(!name.contains('/'), "um nome, não um caminho");
        debug_assert!(
            rel == name || rel.strip_suffix(name).is_some_and(|p| p.ends_with('/')),
            "`rel` é `<pasta>/<name>` ou o próprio `name`"
        );
        if rel.is_empty() {
            return Err(Error::InvalidPath("empty"));
        }
        if rel.len() > MAX_PATH_BYTES {
            return Err(Error::InvalidPath("too long"));
        }
        if self.forbidden || name.chars().any(is_forbidden_char) {
            return Err(Error::InvalidPath("forbidden character"));
        }
        if self.format_char || name.chars().any(is_spoofing_format_char) {
            return Err(Error::InvalidPath("format character"));
        }
        if self.not_nfc || !is_nfc(name) {
            return Err(Error::InvalidPath("not in Unicode NFC"));
        }
        if let Some(reason) = self.component {
            return Err(Error::InvalidPath(reason));
        }
        validate_component(name)
    }
}

/// Caractere de formatação Unicode (categoria Cf) que serve para enganar quem lê um nome de
/// arquivo (P-42b): controles de direção (`U+202A..=U+202E`, `U+2066..=U+2069`: um nome que termina
/// em `.exe` aparece como `.pdf`) e os invisíveis `U+200B`, `U+2060` e `U+FEFF`. A lista é da
/// decisão do dono de 2026-11-30, alargada em 2026-12-01 com `U+2061..=U+2064` (operadores
/// matemáticos invisíveis) e `U+206A..=U+206F` (formatação obsoleta). Não barra a categoria
/// inteira: ZWJ (`U+200D`, emoji composto) e ZWNJ (`U+200C`, persa e línguas indianas) são
/// legítimos, e as marcas de direção `U+200E`, `U+200F` e `U+061C` ficam de fora porque aparecem
/// em nomes em hebraico e árabe. Também ficam de fora, por decisão do dono de 2026-12-01, as tags
/// (Cf em `U+E0001` e `U+E0020..=U+E007F`; as bandeiras emoji de Inglaterra, Escócia e País de
/// Gales usam parte dessa faixa) e, **sem decisão tomada** (não conferidos na fonte), `U+00AD`,
/// `U+2028`, `U+2029`, `U+3164` e `U+FFA0`.
fn is_spoofing_format_char(c: char) -> bool {
    matches!(
        c,
        '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{2061}'..='\u{2064}'
            | '\u{206A}'..='\u{206F}'
            | '\u{200B}'
            | '\u{2060}'
            | '\u{FEFF}'
    )
}

/// `path` sem os caracteres de `is_spoofing_format_char`: o nome sob o qual um perdedor de
/// conflito legado é gravado em disco (P-42b, a), já que o disco nunca recebe esses caracteres.
fn without_spoofing_format_chars(path: &str) -> String {
    path.chars()
        .filter(|c| !is_spoofing_format_char(*c))
        .collect()
}

/// Base do nome de uma cópia de conflito (P-42b, auditoria): o `path` do arquivo em conflito pode
/// ser legado (com caractere de formatação enganoso), mas a cópia é um nome **novo** e tem de passar
/// em `validate_path`. O nome normal fica como está; o legado sai sem os caracteres enganosos; e
/// se o nome limpo seria inválido (componente vazio, termina em ponto, nome reservado, não NFC),
/// a base vira `conflito~<8 hex do sha256 do path ORIGINAL>`, na raiz. O hash é do nome original,
/// e não do limpo, para dois nomes que só diferem pelos caracteres não colidirem. Função pura:
/// todo dispositivo que funde o mesmo par chega ao mesmo nome (ADR 0014).
pub(crate) fn conflict_copy_base(path: &str) -> String {
    let cleaned = without_spoofing_format_chars(path);
    if !path.is_empty() {
        return path.to_string();
    }
    if cleaned == path || validate_path(&cleaned).is_ok() {
        return cleaned;
    }
    let digest = Sha256::digest(path.as_bytes());
    let hash: String = digest[..4].iter().map(|b| format!("{b:02x}")).collect();
    format!("conflito~{hash}")
}

fn validate_component(component: &str) -> Result<(), Error> {
    if component.is_empty() {
        return Err(Error::InvalidPath("empty component"));
    }
    if component == "." || component == ".." {
        return Err(Error::InvalidPath("dot component"));
    }
    if component.len() > MAX_COMPONENT_BYTES {
        return Err(Error::InvalidPath("component too long"));
    }
    if component.ends_with('.') || component.ends_with(' ') {
        return Err(Error::InvalidPath("component ends with dot or space"));
    }
    // Arquivos de trabalho do próprio arca (diário, temporários, original guardado) vivem na mesma
    // pasta dos dados e só se distinguem pelo nome: nunca entram num manifest, em nenhum
    // componente (P-42).
    if is_reserved_name(component) {
        return Err(Error::InvalidPath("reserved name"));
    }
    // O Windows trata `CON.txt` como `CON`: vale o trecho antes do primeiro ponto.
    let stem = component.split('.').next().unwrap_or("").trim_end();
    let upper = stem.to_ascii_uppercase();
    let reserved = matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (upper.len() == 4
            && (upper.starts_with("COM") || upper.starts_with("LPT"))
            && matches!(upper.as_bytes()[3], b'1'..=b'9'));
    if reserved {
        return Err(Error::InvalidPath("reserved name"));
    }
    Ok(())
}

/// Nome de dispositivo: vai parar em nome de arquivo (`.conflito-<dispositivo>-…`), então só
/// ASCII `[A-Za-z0-9._-]`, sem começar por ponto.
pub(crate) fn validate_device(device: &str) -> Result<(), Error> {
    let ok = !device.is_empty()
        && device.len() <= MAX_DEVICE_BYTES
        && !device.starts_with('.')
        && device
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if ok {
        Ok(())
    } else {
        Err(Error::InvalidManifest("invalid device name"))
    }
}

/// `base_version` sem `deserialize_with` viraria `None` se o campo faltasse; aqui ele é obrigatório.
fn required_option<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Hash32>, D::Error> {
    Option::<Hash32>::deserialize(d)
}

/// Destino da serialização: recusa (erro de E/S) o byte que passaria de `MAX_MANIFEST_JSON_BYTES`.
/// `keeping` guarda os bytes (`to_vec`); `counting` só conta (`ensure_fits`).
struct CappedWriter {
    bytes: Vec<u8>,
    written: usize,
    keep: bool,
}

impl CappedWriter {
    fn keeping() -> CappedWriter {
        CappedWriter {
            bytes: Vec::new(),
            written: 0,
            keep: true,
        }
    }

    fn counting() -> CappedWriter {
        CappedWriter {
            bytes: Vec::new(),
            written: 0,
            keep: false,
        }
    }
}

impl std::io::Write for CappedWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.written.saturating_add(buf.len()) > MAX_MANIFEST_JSON_BYTES {
            return Err(std::io::Error::other("manifest JSON over the ceiling"));
        }
        self.written += buf.len();
        if self.keep {
            self.bytes.extend_from_slice(buf);
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Manifest {
    /// Interpreta o JSON decifrado: confere tamanho, JSON estrito (campo desconhecido,
    /// classe desconhecida, lixo no fim e tipos errados são erro) e todas as regras de `validate`.
    pub fn from_slice(bytes: &[u8]) -> Result<Manifest, Error> {
        if bytes.len() > MAX_MANIFEST_JSON_BYTES {
            return Err(Error::InvalidManifest("too large"));
        }
        // A mensagem do serde pode repetir trechos da entrada (nomes de arquivo): descartada.
        let manifest: Manifest = serde_json::from_slice(bytes)
            .map_err(|_| Error::InvalidManifest("malformed or unexpected JSON"))?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Regras que o JSON sozinho não garante: `format_version`, `device`, limite de arquivos,
    /// cada `path`, ordem estrita e unicidade (também sem diferença de caixa).
    pub fn validate(&self) -> Result<(), Error> {
        if u32::from(self.format_version) != FORMAT_VERSION {
            return Err(Error::UnknownFormatVersion(self.format_version));
        }
        validate_device(&self.device)?;
        self.check_file_count()?;
        let mut folded = HashSet::with_capacity(self.files.len());
        for (i, file) in self.files.iter().enumerate() {
            validate_path_shape(&file.path)?;
            if i > 0 {
                let prev = &self.files[i - 1];
                if (prev.class, &prev.path) >= (file.class, &file.path) {
                    return Err(Error::InvalidManifest(
                        "files not in strict (class, path) order",
                    ));
                }
            }
            if !folded.insert((file.class, file.path.to_lowercase())) {
                return Err(Error::InvalidManifest("paths differ only by case"));
            }
        }
        Ok(())
    }

    /// Valida e serializa em JSON compacto, com a ordem de campos fixa. Recusa JSON acima de
    /// `MAX_MANIFEST_JSON_BYTES`, o mesmo teto de `from_slice`: o que se grava é o que se lê. Sem
    /// isso o `snapshot` gravava um manifest que o `DiskStore::get` recusava depois, e o vault
    /// ficava em `Diverged` (P-45 (3), medido no arca#469). `seal`, `snapshot`, `merge` e
    /// `begin_epoch` passam por aqui. O erro não some sozinho: só a pessoa reduz arquivos ou
    /// caminhos, e o texto (`MANIFEST_TOO_LARGE_TO_WRITE`) diz isso.
    pub fn to_vec(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        let mut out = CappedWriter::keeping();
        self.write_json(&mut out)?;
        Ok(out.bytes)
    }

    /// Confere o tamanho do JSON e a contagem de arquivos (`MAX_FILES`), sem o resto do
    /// `validate` e sem guardar o texto: o `snapshot` o usa ANTES de gravar blobs, com uma
    /// projeção da lista final (blob de 64 hex fixos no lugar do que ainda não existe), para a
    /// recusa não deixar blobs órfãos. A regra que vale é a do `to_vec`; esta só a antecipa.
    /// **A ordem é de propósito a inversa da do `to_vec`** (bytes, depois contagem): chamado
    /// sozinho, com os dois tetos estourados ele dá a frase com ação (`MANIFEST_TOO_LARGE_TO_WRITE`),
    /// a que o Warden já mostrava (decisão do dono, Sessão 184). **No `snapshot` isso não alcança
    /// o caso dos dois estourados:** a contagem é recusada antes, logo depois do scan (passo 2b,
    /// `ensure_file_count`), e a pessoa vê "too many files" (decisão do dono, Sessão 188); aqui a
    /// contagem fica como rede para a projeção. A projeção pode divergir da final por um
    /// tamanho que cruzou uma casa decimal entre as duas leituras do arquivo (os bytes) e por um
    /// arquivo que sumiu entre as passadas (a contagem só encolhe; os bytes também, salvo a casa
    /// decimal).
    pub(crate) fn ensure_fits(&self) -> Result<(), Error> {
        self.write_json(&mut CappedWriter::counting())?;
        self.check_file_count()
    }

    /// A regra de contagem, uma só para o `validate` e para `ensure_fits`.
    fn check_file_count(&self) -> Result<(), Error> {
        ensure_file_count(self.files.len())
    }

    /// Serializa em `out`, que para de aceitar bytes acima do teto (o JSON de um vault enorme não
    /// chega a ficar inteiro na memória só para ser recusado).
    fn write_json(&self, out: &mut CappedWriter) -> Result<(), Error> {
        serde_json::to_writer(out, self).map_err(|e| {
            // o único erro de E/S possível é o do `CappedWriter`: passou do teto
            if e.is_io() {
                Error::ManifestTooLarge
            } else {
                Error::InvalidManifest("serialization failed")
            }
        })
    }

    /// Valida, confere que `key_epoch` é o das chaves e cifra como objeto `manifest`.
    pub fn seal(&self, keys: &EpochKeys) -> Result<Sealed, Error> {
        if self.key_epoch != keys.epoch() {
            return Err(Error::WrongKeyEpoch {
                found: self.key_epoch,
                expected: keys.epoch(),
            });
        }
        let json = Zeroizing::new(self.to_vec()?);
        seal(keys, ObjectKind::Manifest, &json)
    }

    /// Decifra como `manifest`, interpreta e confere que o `key_epoch` do corpo é o do cabeçalho.
    pub fn open(keys: &EpochKeys, bytes: &[u8]) -> Result<Manifest, Error> {
        #[cfg(test)]
        OPEN_COUNT.with(|count| count.set(count.get() + 1));
        let json = open(keys, ObjectKind::Manifest, bytes)?;
        let manifest = Manifest::from_slice(&json)?;
        // `open` já provou que o cabeçalho é da época de `keys`; o corpo só é texto cifrado
        // por quem tem a chave e pode divergir dele.
        if manifest.key_epoch != keys.epoch() {
            return Err(Error::WrongKeyEpoch {
                found: manifest.key_epoch,
                expected: keys.epoch(),
            });
        }
        Ok(manifest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{open, seal, VaultKey};
    use crate::envelope::{Header, HEADER_LEN};
    use crate::object::{ObjectId, ObjectKind};
    use crate::FORMAT_VERSION;

    // ---------- ajudantes ----------

    fn keys(epoch: u32) -> EpochKeys {
        let mut k = [0u8; 32];
        for (i, b) in k.iter_mut().enumerate() {
            *b = i as u8;
        }
        EpochKeys::derive(&VaultKey::from_bytes(k), epoch)
    }

    fn h(byte: u8) -> Hash32 {
        Hash32([byte; 32])
    }

    fn entry(path: &str) -> FileEntry {
        FileEntry {
            path: path.to_string(),
            class: Class::Vault,
            blob: h(0xAA),
            size: 10,
            sha256: h(0xBB),
        }
    }

    fn manifest(epoch: u32, paths: &[&str]) -> Manifest {
        Manifest {
            format_version: FORMAT_VERSION as u16,
            key_epoch: epoch,
            base_version: None,
            merged_from: vec![],
            counter: 1,
            device: "portatil-fabio".to_string(),
            created_at: 1_793_455_331_000,
            files: paths.iter().map(|p| entry(p)).collect(),
        }
    }

    /// JSON de um manifest válido, para os testes que o estragam de propósito.
    fn valid_json() -> String {
        let m = manifest(3, &["a.md"]);
        String::from_utf8(m.to_vec().unwrap()).unwrap()
    }

    /// PRNG xorshift de semente fixa, só para gerar entradas de teste.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn hash(&mut self) -> Hash32 {
            let mut out = [0u8; 32];
            for b in &mut out {
                *b = self.next() as u8;
            }
            Hash32(out)
        }
    }

    /// Caminho válido (componentes de até 254 bytes) com exatamente `n` bytes.
    fn path_of_len(n: usize) -> String {
        let mut s = String::new();
        while s.len() < n {
            if !s.is_empty() {
                s.push('/');
            }
            let take = (n - s.len()).min(254);
            s.push_str(&"a".repeat(take));
        }
        assert_eq!(s.len(), n);
        s
    }

    const HEX_AA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const HEX_BB: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    // ---------- Hash32 ----------

    #[test]
    fn hash32_displays_as_64_lowercase_hex_and_parses_back() {
        assert_eq!(h(0xAA).to_string(), HEX_AA);
        assert_eq!(HEX_AA.parse::<Hash32>(), Ok(h(0xAA)));
        let mut bytes = [0u8; 32];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(9);
        }
        let x = Hash32(bytes);
        assert_eq!(x.to_string().parse::<Hash32>(), Ok(x));
    }

    #[test]
    fn hash32_rejects_malformed_strings() {
        let upper = HEX_AA.to_uppercase();
        let short = &HEX_AA[..63];
        let long = format!("{HEX_AA}a");
        let non_hex = HEX_AA.replacen('a', "g", 1);
        let bad = [
            String::new(),
            upper,
            short.to_string(),
            long,
            non_hex,
            format!(" {HEX_AA}"),
            format!("{HEX_AA}\n"),
            format!("0x{}", &HEX_AA[2..]),
            "é".repeat(32),
        ];
        for s in bad {
            assert!(s.parse::<Hash32>().is_err(), "should reject {s:?}");
        }
    }

    // ---------- PathPrefix (P-45 3) ----------

    /// Estado de uma pasta, montado componente a componente como o scan faz ao descer.
    fn prefix_of(folder: &str) -> PathPrefix {
        folder
            .split('/')
            .filter(|c| !c.is_empty())
            .fold(PathPrefix::root(), |p, c| p.child(c))
    }

    fn join_rel(folder: &str, name: &str) -> String {
        if folder.is_empty() {
            name.to_string()
        } else {
            format!("{folder}/{name}")
        }
    }

    /// Pares (pasta, nome) de que o scan precisa: o resultado e o MOTIVO de `PathPrefix` têm de ser
    /// os de `validate_path` sobre o caminho inteiro. Cada recusa tem ao lado um irmão válido
    /// (sentinela): sem ele, uma implementação que recusa tudo passaria.
    fn prefix_cases() -> Vec<(String, String)> {
        let long_folder_ok = path_of_len(MAX_PATH_BYTES - 2); // + "/x" = 4096
        let long_folder_over = path_of_len(MAX_PATH_BYTES - 1); // + "/x" = 4097
        let c255 = "a".repeat(MAX_COMPONENT_BYTES);
        let c256 = "a".repeat(MAX_COMPONENT_BYTES + 1);
        let c256_bytes = "é".repeat(MAX_COMPONENT_BYTES / 2 + 1);
        [
            // válidos (sentinelas)
            ("", "a.md"),
            ("memoria", "projeto-x.md"),
            ("notas", "ação.md"),
            ("a b", "c d.md"),
            ("a/b/c/d", "ok.md"),
            (".obsidian", "app.json"),
            ("", "console.md"),
            ("", "COM10.md"),
            // fase 1 e 2
            ("", ""),
            // fase 3: proibido
            ("a:b", "ok.md"),
            ("a\u{0}b", "ok.md"),
            ("dir", "a|b.md"),
            ("dir", "a*b"),
            ("dir", "a\\b"),
            ("", "a\u{7f}b"),
            // fase 4: formatação enganosa
            ("a\u{202E}b", "ok.md"),
            ("dir", "fatura-\u{202E}fdp.exe"),
            ("x/y", "a\u{200B}b.md"),
            // fase 5: NFC
            ("cafe\u{301}", "ok.md"),
            ("dir", "cafe\u{301}.md"),
            ("\u{1112}\u{1161}\u{11ab}", "a"),
            ("e", "\u{301}"), // marca combinante logo depois do `/`
            ("a/e", "\u{301}b"),
            // fase 6: componentes
            ("CON", "ok.md"),
            ("dir", "aux"),
            ("a.", "ok.md"),
            ("dir", "b "),
            ("..", "ok.md"),
            ("dir", ".."),
            ("dir", "."),
            ("dir", ""),
            ("dir/.arca-kept-0123456789abcdef", "ok.md"),
            ("dir", ".arca-new-1"),
            ("COM1/x", ""),
            // herança: a pasta ruim está 3 níveis acima do nome
            ("CON/x/y/z", "ok.md"),
            ("ok/x/a:b/z", "ok.md"),
            ("ok/x/a\u{202E}b/z", "ok.md"),
            ("ok/cafe\u{301}/y/z", "ok.md"),
            // composição que só acontece SEM o `/` (aceitos com ele, recusados por NFC sem ele)
            ("\u{b47}", "\u{b3e}"),
            ("dir", "\u{b47}\u{b3e}"),
            ("\u{ac00}", "\u{11a8}"),
            ("dir", "\u{ac00}\u{11a8}"),
            ("\u{1100}", "\u{1161}"),
            ("dir", "\u{1100}\u{1161}"),
            ("=", "\u{338}"),
            ("dir", "=\u{338}"),
            ("e\u{316}", "\u{301}"),
            ("dir", "e\u{316}\u{301}"), // sem o `/` o U+0301 compõe com o `e` (`é` + U+0316): recusado
            // duas falhas: vence a fase de menor número, e na fase 6 o componente da pasta vem antes
            ("a\u{202E}b", "a:b"),
            ("a:b", "x\u{200B}"),
            ("a:\u{202E}", "ok.md"),
            ("cafe\u{301}", "a\u{200B}b"),
            ("a\u{200B}b", "e\u{301}"),
            ("CON/a.", "ok.md"),
            ("a./CON", "ok.md"),
            ("e\u{301}", "a:b"),
            ("CON", "a\u{200B}b"),
            ("CON", "e\u{301}"),
            ("a.", "CON"),
            ("CON", "b."),
            ("ok", "CON"),
            // componente de 255 e de 256 bytes
            (c255.as_str(), "ok.md"),
            (c256.as_str(), "ok.md"),
            (c256_bytes.as_str(), "ok.md"),
            ("dir", c255.as_str()),
            ("dir", c256.as_str()),
            // caminho inteiro em 4096 e em 4097 bytes
            (long_folder_ok.as_str(), "x"),
            (long_folder_over.as_str(), "x"),
            // "too long" vence as outras fases: 4094 + `/` + `x:` = 4097 bytes e um `:`
            (long_folder_ok.as_str(), "x:"),
        ]
        .iter()
        .map(|(f, n)| (f.to_string(), n.to_string()))
        .collect()
    }

    #[test]
    fn a_prefix_gives_the_same_result_and_reason_as_the_whole_path() {
        let mut wrong = Vec::new();
        let mut reasons = HashSet::new();
        let mut accepted = 0;
        for (folder, name) in prefix_cases() {
            let rel = join_rel(&folder, &name);
            let expected = validate_path(&rel);
            let got = prefix_of(&folder).check(&rel, &name);
            match &expected {
                Ok(()) => accepted += 1,
                Err(Error::InvalidPath(reason)) => {
                    reasons.insert(*reason);
                }
                Err(other) => wrong.push(format!("{rel:?}: validate_path deu {other:?}")),
            }
            if got != expected {
                wrong.push(format!(
                    "{folder:?} + {name:?}: esperava {expected:?}, veio {got:?}"
                ));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
        // premissa da tabela: aceitos de verdade (piso exato: 8 sentinelas, 2 com marca depois do
        // `/`, o componente de 255 bytes em pasta e em nome, o caminho de 4096 bytes e os 5
        // pares que só compõem sem o `/`) e todos os motivos que o scan pode dar
        assert_eq!(accepted, 18, "aceitos");
        for reason in [
            "empty",
            "too long",
            "forbidden character",
            "format character",
            "not in Unicode NFC",
            "empty component",
            "dot component",
            "component too long",
            "component ends with dot or space",
            "reserved name",
        ] {
            assert!(reasons.contains(reason), "a tabela não exerce {reason:?}");
        }
    }

    /// O argumento de `PathPrefix`: um `/` ao lado de qualquer escalar não muda se ele está em NFC.
    /// Confere todos os escalares Unicode, antes e depois do `/`.
    #[test]
    fn a_slash_next_to_any_scalar_never_changes_nfc() {
        let mut wrong = Vec::new();
        let mut buf = String::new();
        for c in (0..=u32::from(char::MAX)).filter_map(char::from_u32) {
            if c == '/' {
                continue;
            }
            buf.clear();
            buf.push(c);
            let alone = is_nfc(&buf);
            buf.clear();
            buf.extend(['e', '/', c]);
            let after = is_nfc(&buf);
            buf.clear();
            buf.extend([c, '/', 'e']);
            let before = is_nfc(&buf);
            if after != alone || before != alone {
                wrong.push(format!("U+{:04X}: {alone} {after} {before}", u32::from(c)));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    // ---------- validate_path ----------

    #[test]
    fn valid_paths_are_accepted() {
        let at_limit_component = "a".repeat(MAX_COMPONENT_BYTES);
        let at_limit_path = path_of_len(MAX_PATH_BYTES);
        for p in [
            "a.md",
            "memoria/projeto-x.md",
            "notas/ação.md", // NFC
            ".obsidian/app.json",
            "config.toml",
            "a b/c d.md",
            "console.md", // contém "con", mas não é o nome reservado
            "COM10.md",   // só COM1 a COM9 são reservados
            at_limit_component.as_str(),
            at_limit_path.as_str(),
        ] {
            assert_eq!(validate_path(p), Ok(()), "should accept {p:?}");
        }
    }

    #[test]
    fn structurally_bad_paths_are_rejected() {
        for p in [
            "", "/a", "a/", "/", "a//b", "./a", "a/./b", "a/.", ".", "..", "../a", "a/../b",
            "a/..", "a\\b", "C:/x", "a/b:c",
        ] {
            assert!(
                matches!(validate_path(p), Err(Error::InvalidPath(_))),
                "should reject {p:?}"
            );
        }
    }

    #[test]
    fn control_and_forbidden_characters_are_rejected() {
        for p in [
            "a\0b", "a\nb", "a\rb", "a\tb", "a\u{7f}b", "a\u{1b}b", "a<b", "a>b", "a\"b", "a|b",
            "a?b", "a*b",
        ] {
            assert!(
                matches!(validate_path(p), Err(Error::InvalidPath(_))),
                "should reject {p:?}"
            );
        }
    }

    #[test]
    fn non_nfc_paths_are_rejected() {
        let nfc = "caf\u{e9}.md";
        let nfd = "cafe\u{301}.md";
        assert_eq!(validate_path(nfc), Ok(()));
        assert!(matches!(validate_path(nfd), Err(Error::InvalidPath(_))));
        // hangul decomposto (jamo) também não é NFC
        assert!(matches!(
            validate_path("\u{1112}\u{1161}\u{11ab}.md"),
            Err(Error::InvalidPath(_))
        ));
    }

    #[test]
    fn length_limits_are_enforced() {
        let long_component = "a".repeat(MAX_COMPONENT_BYTES + 1);
        // 2 bytes por caractere: o limite é em bytes, não em caracteres
        let long_by_bytes = "é".repeat(MAX_COMPONENT_BYTES / 2 + 1);
        let long_path = path_of_len(MAX_PATH_BYTES + 1);
        assert_eq!(long_path.len(), MAX_PATH_BYTES + 1);
        for p in [long_component, long_by_bytes, long_path] {
            assert!(
                matches!(validate_path(&p), Err(Error::InvalidPath(_))),
                "should reject a path of {} bytes",
                p.len()
            );
        }
    }

    #[test]
    fn windows_reserved_names_are_rejected() {
        for p in [
            "CON",
            "con",
            "Con.txt",
            "dir/NUL.md",
            "PRN",
            "AUX.x",
            "COM1",
            "com9.md",
            "LPT1",
            "lpt9.txt",
            "a/CON/b",
        ] {
            assert!(
                matches!(validate_path(p), Err(Error::InvalidPath(_))),
                "should reject {p:?}"
            );
        }
    }

    #[test]
    fn components_ending_in_dot_or_space_are_rejected() {
        for p in ["a.", "a ", "dir./x", "dir /x", "x/y."] {
            assert!(
                matches!(validate_path(p), Err(Error::InvalidPath(_))),
                "should reject {p:?}"
            );
        }
    }

    /// P-42: os nomes dos arquivos de trabalho do próprio arca (diário, temporários do `apply` e
    /// do `write_atomic`, original guardado) nunca entram num manifest, nem como arquivo nem como
    /// pasta, em qualquer posição do caminho.
    #[test]
    fn work_file_names_are_rejected_in_any_component() {
        for p in [
            ".arca-apply-journal",
            ".arca-new-0",
            ".arca-old-12",
            ".tmp-0123456789abcdef",
            ".arca-kept-0123456789abcdef",
            "a/.arca-new-3/b.md",
            ".arca-old-7/x",
            "dir/sub/.tmp-ffffffffffffffff",
            "dir/.arca-apply-journal/x",
        ] {
            assert_eq!(
                validate_path(p),
                Err(Error::InvalidPath("reserved name")),
                "should reject {p:?}"
            );
        }
    }

    /// Quase-nomes continuam válidos: só o formato exato dos arquivos de trabalho é reservado.
    #[test]
    fn names_that_only_look_like_work_files_are_accepted() {
        for p in [
            ".arca-new-",
            ".arca-new-1x",
            ".arca-old",
            ".tmp-notes",
            ".tmp-0123456789abcde",
            ".tmp-0123456789ABCDEF",
            "a.arca-new-0",
            ".arca-new-0.md",
            ".arca-apply-journal.md",
            "dir/.arca-new-x/file.md",
        ] {
            assert_eq!(validate_path(p), Ok(()), "should accept {p:?}");
        }
    }

    /// P-42b: os caracteres de formatação que enganam a leitura de um nome (controles de direção e
    /// invisíveis) nunca entram num manifest, no começo, no meio ou no fim de qualquer componente.
    /// A lista é a de `PENDING.md` (P-42b), na decisão de 2026-11-30. Coleta todas as falhas e
    /// afirma no fim, para um caractere que passa não esconder os outros.
    #[test]
    fn spoofing_format_characters_are_rejected_in_any_component_and_position() {
        let banned = [
            '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}', '\u{2066}', '\u{2067}',
            '\u{2068}', '\u{2069}', '\u{200B}', '\u{2060}', '\u{FEFF}', '\u{2061}', '\u{2062}',
            '\u{2063}', '\u{2064}', '\u{206A}', '\u{206B}', '\u{206C}', '\u{206D}', '\u{206E}',
            '\u{206F}',
        ];
        let mut passed = Vec::new();
        for c in banned {
            for p in [
                format!("{c}"),
                format!("{c}a.md"),
                format!("a{c}b.md"),
                format!("a.md{c}"),
                format!("dir{c}/x.md"),
                format!("dir/{c}sub/x.md"),
            ] {
                if validate_path(&p) != Err(Error::InvalidPath("format character")) {
                    passed.push(format!(
                        "U+{:04X} em {p:?}: {:?}",
                        c as u32,
                        validate_path(&p)
                    ));
                }
            }
        }
        assert!(
            passed.is_empty(),
            "não recusados pelo motivo certo: {passed:#?}"
        );
    }

    /// O caso que dá nome à regra: um `.exe` que aparece como `.pdf` pela inversão de direção. O
    /// motivo é o do caractere, não o de outra regra (um `InvalidPath(_)` qualquer passaria).
    #[test]
    fn a_name_that_reads_as_another_extension_is_refused_for_its_format_character() {
        assert_eq!(
            validate_path("fatura-\u{202E}fdp.exe"),
            Err(Error::InvalidPath("format character"))
        );
    }

    /// Os limites da lista: ZWJ e ZWNJ (nomes legítimos), as marcas de direção que ficaram de fora
    /// por decisão, e os vizinhos de cada faixa (a lista está no array abaixo).
    #[test]
    fn joiners_direction_marks_and_neighbours_of_the_banned_ranges_are_accepted() {
        let mut refused = Vec::new();
        for p in [
            "fam\u{ed}lia-\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}.md", // emoji composto (ZWJ)
            "\u{645}\u{6CC}\u{200C}\u{62E}\u{648}\u{627}\u{647}\u{645}.txt", // persa (ZWNJ)
            "a\u{200E}b.md",                                               // LRM
            "a\u{200F}b.md",                                               // RLM
            "a\u{61C}b.md",                                                // ALM
            "a\u{2029}b.md", // logo antes de U+202A (não é Cf)
            "a\u{202F}b.md", // logo depois de U+202E
            "a\u{2065}b.md", // logo antes de U+2066 e logo depois de U+2064
            "a\u{2070}b.md", // logo depois de U+206F
            "a\u{200A}b.md", // logo antes de U+200B
            "a\u{205F}b.md", // logo antes de U+2060
            "a\u{FEFE}b.md", // logo antes de U+FEFF
            "a\u{FF00}b.md", // logo depois de U+FEFF
            // as tags ficam aceitas por decisão: a bandeira da Inglaterra é um emoji de verdade
            "bandeira-\u{1F3F4}\u{E0067}\u{E0062}\u{E0065}\u{E006E}\u{E0067}\u{E007F}.md",
        ] {
            if validate_path(p) != Ok(()) {
                refused.push(format!("{p:?}: {:?}", validate_path(p)));
            }
        }
        assert!(refused.is_empty(), "recusados sem dever: {refused:#?}");
    }

    /// P-42b (auditoria, itens 1 e 2): a base do nome da cópia de conflito é o próprio nome quando
    /// ele é normal, o nome sem os caracteres enganosos quando o resultado é válido, e um nome de
    /// reserva `conflito~<8 hex do sha256 do path original>` quando o nome limpo seria inválido
    /// (componente vazio, termina em ponto, nome reservado...). É uma função pura: todo dispositivo
    /// que funde o mesmo par chega ao mesmo nome (ADR 0014).
    #[test]
    fn the_conflict_copy_base_is_the_name_cleaned_or_a_reserve_name() {
        assert_eq!(conflict_copy_base("app.toml"), "app.toml");
        assert_eq!(conflict_copy_base("app\u{200B}.toml"), "app.toml");
        assert_eq!(conflict_copy_base("sub\u{FEFF}/x.json"), "sub/x.json");
        // as faixas acrescentadas à lista depois: invisível matemático e formatação obsoleta
        assert_eq!(conflict_copy_base("app\u{2063}.toml"), "app.toml");
        assert_eq!(conflict_copy_base("sub\u{206F}/x.json"), "sub/x.json");
        // ZWJ e ZWNJ são legítimos: nada a limpar
        assert_eq!(
            conflict_copy_base("a\u{200D}b\u{200C}.toml"),
            "a\u{200D}b\u{200C}.toml"
        );
        for p in [
            "d/\u{200B}/x",
            "CO\u{200B}N.toml",
            "x.\u{200B}",
            "d/\u{200B}",
            "\u{200B}",
        ] {
            let base = conflict_copy_base(p);
            assert!(
                base.starts_with("conflito~") && base.len() == "conflito~".len() + 8,
                "{p:?} -> {base:?}"
            );
            assert_eq!(validate_path(&base), Ok(()), "{p:?} -> {base:?}");
            assert_eq!(conflict_copy_base(p), base, "determinístico: {p:?}");
        }
        // o hash é do nome ORIGINAL: dois nomes que só diferem pelos caracteres não colidem
        assert_ne!(
            conflict_copy_base("d/\u{200B}/x"),
            conflict_copy_base("d/\u{200B}\u{200B}/x")
        );
    }

    /// P-42b etapa 2: um manifest já gravado com um nome enganoso abre, serializa e sela de novo
    /// sem mudar (o `merge` e o `carried` re-selam entradas herdadas); só nome **novo** é barrado,
    /// por `validate_path` (scan, cópia de conflito, diário).
    #[test]
    fn a_manifest_with_a_legacy_spoofing_name_still_opens_and_reseals() {
        for p in [
            "nota\u{200B}.md",
            "fatura-\u{202E}fdp.exe",
            "sub\u{FEFF}/c.md",
        ] {
            let m = manifest(3, &[p]);
            let json = m
                .to_vec()
                .unwrap_or_else(|e| panic!("to_vec recusou {p:?}: {e:?}"));
            assert_eq!(Manifest::from_slice(&json), Ok(m.clone()), "{p:?}");
            let sealed = m.seal(&keys(3)).unwrap();
            assert_eq!(Manifest::open(&keys(3), &sealed.bytes), Ok(m), "{p:?}");
            // e o mesmo nome, como nome novo, segue recusado
            assert_eq!(
                validate_path(p),
                Err(Error::InvalidPath("format character")),
                "{p:?}"
            );
        }
    }

    #[test]
    fn path_error_never_repeats_the_path() {
        let err = validate_path("segredo/../nome-secreto.md").unwrap_err();
        let text = format!("{err} {err:?}");
        assert!(!text.contains("segredo") && !text.contains("nome-secreto"));
    }

    // ---------- serialização ----------

    /// Vetor fixo: o JSON canônico é contrato de formato (é o que vai cifrado).
    #[test]
    fn golden_json() {
        let m = Manifest {
            format_version: 1,
            key_epoch: 3,
            base_version: None,
            merged_from: vec![],
            counter: 17,
            device: "portatil-fabio".to_string(),
            // fixture: só o formato (u64) importa; era 2026-10-31T14:02:11Z em segundos, lida
            // hoje como ms (= 1970-01-21T18:10:55Z)
            created_at: 1_793_455_331,
            files: vec![FileEntry {
                path: "memoria/projeto-x.md".to_string(),
                class: Class::Vault,
                blob: h(0xAA),
                size: 2048,
                sha256: h(0xBB),
            }],
        };
        let expected = format!(
            concat!(
                r#"{{"format_version":1,"key_epoch":3,"base_version":null,"counter":17,"#,
                r#""device":"portatil-fabio","created_at":1793455331,"files":["#,
                r#"{{"path":"memoria/projeto-x.md","class":"vault","blob":"{aa}","#,
                r#""size":2048,"sha256":"{bb}"}}]}}"#
            ),
            aa = HEX_AA,
            bb = HEX_BB
        );
        assert_eq!(String::from_utf8(m.to_vec().unwrap()).unwrap(), expected);
        assert_eq!(Manifest::from_slice(expected.as_bytes()), Ok(m));
    }

    #[test]
    fn merged_from_appears_only_when_not_empty() {
        let mut m = manifest(1, &["a.md"]);
        assert!(!valid_json().contains("merged_from"));
        m.base_version = Some(h(1));
        m.merged_from = vec![h(1), h(2)];
        let json = String::from_utf8(m.to_vec().unwrap()).unwrap();
        assert!(json.contains(&format!(r#""merged_from":["{}","{}"]"#, h(1), h(2))));
        assert_eq!(Manifest::from_slice(json.as_bytes()), Ok(m));
    }

    #[test]
    fn empty_vault_and_all_classes_round_trip() {
        let empty = manifest(0, &[]);
        assert_eq!(Manifest::from_slice(&empty.to_vec().unwrap()), Ok(empty));

        let mut m = manifest(u32::MAX, &["a.md", "b.toml", "c/d"]);
        m.files[1].class = Class::Config;
        m.files[2].class = Class::Secret;
        m.files[0].size = u64::MAX;
        m.counter = u64::MAX;
        m.created_at = u64::MAX;
        m.base_version = Some(h(9));
        assert_eq!(Manifest::from_slice(&m.to_vec().unwrap()), Ok(m));
    }

    #[test]
    fn to_vec_refuses_an_invalid_manifest() {
        let mut m = manifest(1, &["b.md", "a.md"]); // fora de ordem
        assert!(matches!(m.to_vec(), Err(Error::InvalidManifest(_))));
        m.files = vec![entry("../x")];
        assert!(matches!(m.to_vec(), Err(Error::InvalidPath(_))));
    }

    // ---------- from_slice: entrada hostil ----------

    #[test]
    fn unknown_format_version_is_rejected() {
        for v in [0, 2, 3, 255] {
            let json =
                valid_json().replace(r#""format_version":1"#, &format!(r#""format_version":{v}"#));
            assert_eq!(
                Manifest::from_slice(json.as_bytes()),
                Err(Error::UnknownFormatVersion(v)),
                "version {v}"
            );
        }
    }

    #[test]
    fn unknown_fields_are_rejected_at_both_levels() {
        let top = valid_json().replacen('{', r#"{"extra":1,"#, 1);
        assert!(Manifest::from_slice(top.as_bytes()).is_err());
        let nested = valid_json().replace(r#""class":"vault""#, r#""class":"vault","extra":1"#);
        assert!(Manifest::from_slice(nested.as_bytes()).is_err());
    }

    #[test]
    fn unknown_class_is_rejected() {
        for c in ["Vault", "VAULT", "secrets", "", "other"] {
            let json = valid_json().replace(r#""class":"vault""#, &format!(r#""class":"{c}""#));
            assert!(
                matches!(
                    Manifest::from_slice(json.as_bytes()),
                    Err(Error::InvalidManifest(_))
                ),
                "class {c:?}"
            );
        }
    }

    #[test]
    fn missing_fields_are_rejected() {
        for field in [
            "format_version",
            "key_epoch",
            "base_version",
            "counter",
            "device",
            "created_at",
            "files",
        ] {
            let mut v: serde_json::Value = serde_json::from_str(&valid_json()).unwrap();
            v.as_object_mut().unwrap().remove(field);
            let bytes = serde_json::to_vec(&v).unwrap();
            assert!(Manifest::from_slice(&bytes).is_err(), "without {field}");
        }
        for field in ["path", "class", "blob", "size", "sha256"] {
            let mut v: serde_json::Value = serde_json::from_str(&valid_json()).unwrap();
            v["files"][0].as_object_mut().unwrap().remove(field);
            let bytes = serde_json::to_vec(&v).unwrap();
            assert!(
                Manifest::from_slice(&bytes).is_err(),
                "entry without {field}"
            );
        }
    }

    #[test]
    fn wrong_types_and_ranges_are_rejected() {
        let cases = [
            (r#""key_epoch":3"#, r#""key_epoch":-1"#),
            (r#""key_epoch":3"#, r#""key_epoch":4294967296"#),
            (r#""key_epoch":3"#, r#""key_epoch":3.5"#),
            (r#""key_epoch":3"#, r#""key_epoch":"3""#),
            (r#""counter":1"#, r#""counter":-1"#),
            (r#""counter":1"#, r#""counter":18446744073709551616"#),
            (r#""size":10"#, r#""size":-1"#),
            (r#""size":10"#, r#""size":1e3"#),
            (r#""base_version":null"#, r#""base_version":"curto""#),
            (r#""base_version":null"#, r#""base_version":1"#),
            (r#""files":["#, r#""files":{"#),
            (r#""format_version":1"#, r#""format_version":65536"#),
        ];
        for (from, to) in cases {
            let json = valid_json().replace(from, to);
            assert_ne!(json, valid_json(), "replacement missed: {from}");
            assert!(Manifest::from_slice(json.as_bytes()).is_err(), "{to}");
        }
    }

    #[test]
    fn malformed_hashes_are_rejected() {
        let upper = HEX_AA.to_uppercase();
        for bad in [&HEX_AA[..63], upper.as_str(), "", "zz"] {
            let json = valid_json().replacen(HEX_AA, bad, 1);
            assert!(
                Manifest::from_slice(json.as_bytes()).is_err(),
                "hash {bad:?}"
            );
        }
        let json = valid_json().replacen(
            r#""base_version":null"#,
            r#""merged_from":["x"],"base_version":null"#,
            1,
        );
        assert!(Manifest::from_slice(json.as_bytes()).is_err());
    }

    #[test]
    fn empty_garbage_trailing_and_non_utf8_input_is_rejected() {
        let valid = valid_json();
        let trailing = format!("{valid}x");
        let two = format!("{valid}{valid}");
        let bad: [&[u8]; 7] = [
            b"",
            b"null",
            b"[]",
            b"{}",
            trailing.as_bytes(),
            two.as_bytes(),
            b"\xff\xfe\x00",
        ];
        for input in bad {
            assert!(Manifest::from_slice(input).is_err(), "{input:?}");
        }
        // BOM no começo: JSON estrito não aceita
        let bom = format!("\u{feff}{valid}");
        assert!(Manifest::from_slice(bom.as_bytes()).is_err());
    }

    #[test]
    fn truncation_at_every_length_is_an_error_not_a_panic() {
        let json = valid_json().into_bytes();
        for len in 0..json.len() {
            assert!(Manifest::from_slice(&json[..len]).is_err(), "length {len}");
        }
        assert!(Manifest::from_slice(&json).is_ok());
    }

    /// Manifest cujo JSON tem exatamente `target` bytes. O volume vem de `merged_from` (cada hash
    /// custa 67 bytes no JSON: 64 hex, duas aspas e a vírgula) e o ajuste fino, de até 66 bytes, do
    /// tamanho do caminho; `validate` não limita `merged_from`, então o que o teste exerce é só a
    /// regra do tamanho do JSON. A premissa (o tamanho bate) é conferida aqui.
    fn manifest_with_json_len(target: usize) -> Manifest {
        let json_len = |m: &Manifest| serde_json::to_vec(m).unwrap().len();
        let mut m = manifest(1, &["a.md"]);
        m.merged_from = vec![h(1)];
        let one = json_len(&m);
        let extra = (target - one) / 67;
        m.merged_from = vec![h(1); 1 + extra];
        let rest = target - json_len(&m);
        assert!(rest < 67, "o ajuste do caminho cabe em 66 bytes: {rest}");
        m.files[0].path = "a".repeat(4 + rest);
        assert_eq!(
            json_len(&m),
            target,
            "o JSON do fixture tem o tamanho pedido"
        );
        m
    }

    #[test]
    fn writing_a_manifest_over_the_json_ceiling_is_refused_like_reading_it() {
        // o limite exato é aceito na escrita E na leitura (o que se grava é o que se lê)
        let at_limit = manifest_with_json_len(MAX_MANIFEST_JSON_BYTES);
        let json = at_limit.to_vec().expect("o limite exato é aceito");
        assert_eq!(json.len(), MAX_MANIFEST_JSON_BYTES);
        assert_eq!(Manifest::from_slice(&json).as_ref(), Ok(&at_limit));
        // 1 byte a mais: a escrita recusa, com a frase de `MANIFEST_TOO_LARGE_TO_WRITE`, e a
        // leitura do mesmo JSON recusaria também (é a assimetria medida no arca#466)
        let over = manifest_with_json_len(MAX_MANIFEST_JSON_BYTES + 1);
        assert_eq!(over.to_vec(), Err(Error::ManifestTooLarge));
        let over_json = serde_json::to_vec(&over).unwrap();
        assert_eq!(
            Manifest::from_slice(&over_json),
            Err(Error::InvalidManifest("too large"))
        );
    }

    #[test]
    fn sealing_a_manifest_over_the_json_ceiling_is_refused_and_seals_nothing() {
        let keys = keys(1);
        // um manifest pequeno sela (a recusa de baixo não é "sela nunca"); o limite exato já é
        // coberto pelo teste de `to_vec`, sem cifrar 64 MiB em build de teste (~10 s) à toa
        assert!(manifest(1, &["a.md"]).seal(&keys).is_ok());
        let over = manifest_with_json_len(MAX_MANIFEST_JSON_BYTES + 1);
        assert_eq!(over.seal(&keys).map(|s| s.id), Err(Error::ManifestTooLarge));
    }

    #[test]
    fn ensure_fits_accepts_the_exact_ceiling_and_refuses_one_byte_more() {
        assert_eq!(
            manifest_with_json_len(MAX_MANIFEST_JSON_BYTES).ensure_fits(),
            Ok(())
        );
        assert_eq!(
            manifest_with_json_len(MAX_MANIFEST_JSON_BYTES + 1).ensure_fits(),
            Err(Error::ManifestTooLarge)
        );
    }

    /// P-45 (3), limite 3: a pré-checagem do `snapshot` também recusa a contagem acima de
    /// `MAX_FILES`, com o mesmo erro do `validate` (que o `seal` aplicaria no fim).
    #[test]
    fn ensure_fits_accepts_max_files_and_refuses_one_more() {
        let paths: Vec<String> = (0..=MAX_FILES).map(|i| format!("{i:06}.md")).collect();
        let mut m = manifest(1, &[]);
        m.files = paths[..MAX_FILES].iter().map(|p| entry(p)).collect();
        assert!(serde_json::to_vec(&m).unwrap().len() < MAX_MANIFEST_JSON_BYTES);
        assert_eq!(m.ensure_fits(), Ok(()));
        m.files.push(entry(&paths[MAX_FILES]));
        assert!(serde_json::to_vec(&m).unwrap().len() < MAX_MANIFEST_JSON_BYTES);
        assert_eq!(
            m.ensure_fits(),
            Err(Error::InvalidManifest("too many files"))
        );
    }

    /// Decisão do dono (Sessão 184): quando a contagem E os bytes estouram, o `ensure_fits` (a
    /// pré-checagem do passo 3b) dá a frase com ação (`MANIFEST_TOO_LARGE_TO_WRITE`), como no #470,
    /// e não "too many files". Só a contagem estourada (JSON pequeno) dá "too many files". **No
    /// `snapshot` a contagem vence antes (passo 2b, Sessão 188):** este teste fixa só o `ensure_fits`.
    #[test]
    fn ensure_fits_with_count_and_bytes_both_over_gives_the_sentence_with_the_action() {
        let long = "a".repeat(600);
        let mut m = manifest(1, &[]);
        m.files = (0..=MAX_FILES)
            .map(|i| entry(&format!("{i:06}{long}")))
            .collect();
        // premissas: os dois tetos estão mesmo estourados
        assert!(m.files.len() > MAX_FILES);
        assert!(serde_json::to_vec(&m).unwrap().len() > MAX_MANIFEST_JSON_BYTES);
        assert_eq!(m.ensure_fits(), Err(Error::ManifestTooLarge));
    }

    #[test]
    fn the_too_large_texts_are_the_approved_sentences() {
        assert_eq!(
            MANIFEST_TOO_LARGE_TO_WRITE,
            "too large: this vault has more files or longer relative paths than one manifest can hold; remove files or use shorter relative paths"
        );
        assert_eq!(
            MERGED_MANIFEST_TOO_LARGE,
            "too large: the merged manifest would exceed what one manifest can hold; this needs a smaller vault on one of the devices"
        );
    }

    /// O texto que a pessoa vê não mudou com a variante tipada: o prefixo e a frase de cada uma,
    /// sem trocar uma pela outra (arca, P-45 (3), item 5).
    #[test]
    fn the_typed_too_large_errors_display_exactly_the_old_texts() {
        assert_eq!(
            Error::ManifestTooLarge.to_string(),
            format!("invalid manifest: {MANIFEST_TOO_LARGE_TO_WRITE}")
        );
        assert_eq!(
            Error::MergedManifestTooLarge.to_string(),
            format!("invalid manifest: {MERGED_MANIFEST_TOO_LARGE}")
        );
        assert_ne!(
            Error::ManifestTooLarge.to_string(),
            Error::MergedManifestTooLarge.to_string()
        );
    }

    #[test]
    fn oversized_input_is_rejected_before_parsing() {
        let valid = valid_json();
        // JSON válido com espaços até passar do teto: só o tamanho o torna inválido
        let mut big = valid.into_bytes();
        big.resize(MAX_MANIFEST_JSON_BYTES + 1, b' ');
        assert!(matches!(
            Manifest::from_slice(&big),
            Err(Error::InvalidManifest(_))
        ));
        big.truncate(MAX_MANIFEST_JSON_BYTES);
        assert!(Manifest::from_slice(&big).is_ok());
    }

    #[test]
    fn parse_error_never_repeats_input() {
        let json = valid_json().replacen('{', r#"{"SEGREDO-NOME-DE-ARQUIVO":1,"#, 1);
        let err = Manifest::from_slice(json.as_bytes()).unwrap_err();
        let text = format!("{err} {err:?}");
        assert!(!text.contains("SEGREDO"), "{text}");
    }

    #[test]
    fn an_invalid_path_inside_the_json_is_rejected() {
        for p in ["../x", "/abs", "a//b", "", "CON", "cafe\\u0301.md"] {
            let json = valid_json().replace(r#""path":"a.md""#, &format!(r#""path":"{p}""#));
            assert!(Manifest::from_slice(json.as_bytes()).is_err(), "path {p:?}");
        }
    }

    // ---------- validate: dispositivo, ordem, unicidade, limite ----------

    #[test]
    fn device_name_rules() {
        let at_limit = "d".repeat(MAX_DEVICE_BYTES);
        for ok in ["portatil-fabio", "a", "pc_1.local", at_limit.as_str()] {
            let mut m = manifest(1, &[]);
            m.device = ok.to_string();
            assert_eq!(m.validate(), Ok(()), "{ok:?}");
        }
        let too_long = "d".repeat(MAX_DEVICE_BYTES + 1);
        for bad in [
            "",
            ".oculto",
            "a b",
            "a/b",
            "a\\b",
            "ação",
            "a\nb",
            "a\0b",
            too_long.as_str(),
        ] {
            let mut m = manifest(1, &[]);
            m.device = bad.to_string();
            assert!(
                matches!(m.validate(), Err(Error::InvalidManifest(_))),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn files_must_be_in_strictly_increasing_path_order() {
        assert_eq!(manifest(1, &["a.md", "b.md", "c/d.md"]).validate(), Ok(()));
        for paths in [
            &["b.md", "a.md"][..],
            &["a.md", "a.md"], // duplicata exata
            &["a.md", "c.md", "b.md"],
        ] {
            assert!(
                matches!(
                    manifest(1, paths).validate(),
                    Err(Error::InvalidManifest(_))
                ),
                "{paths:?}"
            );
        }
    }

    /// Ordem por bytes: maiúsculas vêm antes de minúsculas. Não é ordem "natural".
    #[test]
    fn order_is_by_bytes_not_by_locale() {
        assert_eq!(manifest(1, &["B.md", "a.md"]).validate(), Ok(()));
        assert!(manifest(1, &["a.md", "B.md"]).validate().is_err());
    }

    #[test]
    fn paths_differing_only_by_case_are_rejected_as_duplicates() {
        // Em ordem de bytes e distintos, mas colidem em macOS e Windows
        assert!(matches!(
            manifest(1, &["A.md", "a.md"]).validate(),
            Err(Error::InvalidManifest(_))
        ));
        assert!(matches!(
            manifest(1, &["Notas/x.md", "notas/x.md"]).validate(),
            Err(Error::InvalidManifest(_))
        ));
    }

    /// Entrada com classe explícita, para os testes de identidade `(classe, path)` (P-23).
    fn classed(class: Class, path: &str) -> FileEntry {
        FileEntry {
            class,
            ..entry(path)
        }
    }

    fn with_files(files: Vec<FileEntry>) -> Manifest {
        Manifest {
            files,
            ..manifest(1, &[])
        }
    }

    #[test]
    fn same_path_in_different_classes_is_valid() {
        // `config.toml` na raiz do Vault e o `config.toml` da classe `config` (P-23)
        let m = with_files(vec![
            classed(Class::Vault, "config.toml"),
            classed(Class::Config, "config.toml"),
            classed(Class::Secret, "config.toml"),
        ]);
        assert_eq!(m.validate(), Ok(()));
        // e sobrevive a ida e volta em JSON
        let back = Manifest::from_slice(&m.to_vec().unwrap()).unwrap();
        assert_eq!(back, m);
    }

    #[test]
    fn same_path_in_the_same_class_is_still_a_duplicate() {
        for class in [Class::Vault, Class::Config, Class::Secret] {
            let m = with_files(vec![classed(class, "a.md"), classed(class, "a.md")]);
            assert!(
                matches!(m.validate(), Err(Error::InvalidManifest(_))),
                "{class:?}"
            );
        }
    }

    /// A ordem estrita é por `(classe, path)`: primeiro a classe (vault, config, secret),
    /// depois o `path` em bytes.
    #[test]
    fn files_are_ordered_by_class_then_path() {
        let ok = with_files(vec![
            classed(Class::Vault, "z.md"),
            classed(Class::Config, "a.toml"),
            classed(Class::Secret, "a.json"),
        ]);
        assert_eq!(ok.validate(), Ok(()));
        for files in [
            // classe fora de ordem, mesmo com o `path` crescente
            vec![classed(Class::Config, "a"), classed(Class::Vault, "b")],
            vec![classed(Class::Secret, "a"), classed(Class::Config, "b")],
            // mesma classe, `path` fora de ordem
            vec![classed(Class::Config, "b"), classed(Class::Config, "a")],
        ] {
            assert!(
                matches!(
                    with_files(files.clone()).validate(),
                    Err(Error::InvalidManifest(_))
                ),
                "{files:?}"
            );
        }
    }

    /// A colisão por caixa (macOS e Windows) só existe dentro de uma pasta de classe: classes
    /// diferentes vivem em pastas diferentes.
    #[test]
    fn case_collisions_are_checked_within_a_class_only() {
        let across = with_files(vec![
            classed(Class::Vault, "A.md"),
            classed(Class::Config, "a.md"),
        ]);
        assert_eq!(across.validate(), Ok(()));
        let within = with_files(vec![
            classed(Class::Config, "A.md"),
            classed(Class::Config, "a.md"),
        ]);
        assert!(matches!(within.validate(), Err(Error::InvalidManifest(_))));
    }

    #[test]
    fn file_count_limit_is_enforced() {
        let paths: Vec<String> = (0..=MAX_FILES).map(|i| format!("{i:06}.md")).collect();
        let mut m = manifest(1, &[]);
        m.files = paths[..MAX_FILES].iter().map(|p| entry(p)).collect();
        assert_eq!(m.validate(), Ok(()));
        m.files.push(entry(&paths[MAX_FILES]));
        assert!(matches!(m.validate(), Err(Error::InvalidManifest(_))));
        // e a leitura de um JSON desse tamanho também recusa
        let json = serde_json::to_vec(&m).unwrap();
        assert!(json.len() < MAX_MANIFEST_JSON_BYTES);
        assert!(matches!(
            Manifest::from_slice(&json),
            Err(Error::InvalidManifest(_))
        ));
    }

    #[test]
    fn wrong_format_version_in_a_value_is_refused_by_validate() {
        let mut m = manifest(1, &[]);
        m.format_version = 2;
        assert_eq!(m.validate(), Err(Error::UnknownFormatVersion(2)));
    }

    // ---------- seal / open ----------

    #[test]
    fn seal_then_open_round_trips() {
        let m = manifest(3, &["a.md", "b/c.md"]);
        let sealed = m.seal(&keys(3)).unwrap();
        assert_eq!(sealed.id, ObjectId::of(ObjectKind::Manifest, &sealed.bytes));
        assert_eq!(sealed.id.kind, ObjectKind::Manifest);
        let (header, _) = Header::decode(&sealed.bytes).unwrap();
        assert_eq!(header.kind, ObjectKind::Manifest);
        assert_eq!(header.key_epoch, 3);
        assert_eq!(Manifest::open(&keys(3), &sealed.bytes), Ok(m));
    }

    #[test]
    fn sealed_bytes_do_not_contain_paths_or_device() {
        let m = manifest(3, &["segredo/projeto-x.md"]);
        let sealed = m.seal(&keys(3)).unwrap();
        let hay = &sealed.bytes;
        for needle in [&b"segredo"[..], b"projeto-x", b"portatil-fabio"] {
            assert!(!hay.windows(needle.len()).any(|w| w == needle));
        }
    }

    #[test]
    fn sealing_the_same_manifest_twice_gives_different_objects() {
        let m = manifest(3, &["a.md"]);
        let a = m.seal(&keys(3)).unwrap();
        let b = m.seal(&keys(3)).unwrap();
        assert_ne!(a.id, b.id);
    }

    #[test]
    fn seal_refuses_a_manifest_from_another_epoch_than_the_keys() {
        let m = manifest(5, &["a.md"]);
        assert_eq!(
            m.seal(&keys(3)),
            Err(Error::WrongKeyEpoch {
                found: 5,
                expected: 3
            })
        );
    }

    #[test]
    fn seal_refuses_an_invalid_manifest() {
        let m = manifest(3, &["b.md", "a.md"]);
        assert!(matches!(m.seal(&keys(3)), Err(Error::InvalidManifest(_))));
    }

    #[test]
    fn open_refuses_a_body_whose_epoch_differs_from_the_header() {
        // Quem tem a chave da época 3 cifra um corpo que diz "época 5". A tag confere
        // (o cabeçalho é íntegro), mas o corpo mente: tem de ser recusado.
        let forged = manifest(5, &["a.md"]).to_vec().unwrap();
        let sealed = seal(&keys(3), ObjectKind::Manifest, &forged).unwrap();
        assert_eq!(
            Manifest::open(&keys(3), &sealed.bytes),
            Err(Error::WrongKeyEpoch {
                found: 5,
                expected: 3
            })
        );
    }

    #[test]
    fn open_refuses_a_valid_envelope_with_an_invalid_body() {
        for body in [&b"not json"[..], b"{}", b""] {
            let sealed = seal(&keys(3), ObjectKind::Manifest, body).unwrap();
            assert!(
                matches!(
                    Manifest::open(&keys(3), &sealed.bytes),
                    Err(Error::InvalidManifest(_))
                ),
                "{body:?}"
            );
        }
    }

    #[test]
    fn open_refuses_wrong_kind_wrong_epoch_wrong_key_and_tampering() {
        let m = manifest(3, &["a.md"]);
        let sealed = m.seal(&keys(3)).unwrap();

        let blob = seal(&keys(3), ObjectKind::Blob, &m.to_vec().unwrap()).unwrap();
        assert_eq!(
            Manifest::open(&keys(3), &blob.bytes),
            Err(Error::KindMismatch)
        );

        assert_eq!(
            Manifest::open(&keys(4), &sealed.bytes),
            Err(Error::WrongKeyEpoch {
                found: 3,
                expected: 4
            })
        );

        let other = EpochKeys::derive(&VaultKey::from_bytes([9u8; 32]), 3);
        assert_eq!(Manifest::open(&other, &sealed.bytes), Err(Error::Decrypt));

        for i in [0, HEADER_LEN, HEADER_LEN + 5, sealed.bytes.len() - 1] {
            let mut bad = sealed.bytes.clone();
            bad[i] ^= 0x01;
            assert!(Manifest::open(&keys(3), &bad).is_err(), "byte {i}");
        }
    }

    #[test]
    fn what_open_returns_is_what_blob_open_decrypts_to() {
        let m = manifest(3, &["a.md"]);
        let sealed = m.seal(&keys(3)).unwrap();
        let plain = open(&keys(3), ObjectKind::Manifest, &sealed.bytes).unwrap();
        assert_eq!(plain.as_slice(), m.to_vec().unwrap().as_slice());
    }

    // ---------- propriedades ----------

    #[test]
    fn random_manifests_round_trip_through_json_and_seal() {
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
        for round in 0..200u32 {
            let n = (rng.next() % 20) as usize;
            let epoch = (rng.next() % 5) as u32;
            let mut m = manifest(epoch, &[]);
            m.counter = rng.next();
            m.created_at = rng.next();
            m.base_version = rng.next().is_multiple_of(2).then(|| rng.hash());
            if rng.next().is_multiple_of(4) {
                m.merged_from = vec![rng.hash(), rng.hash()];
            }
            for i in 0..n {
                m.files.push(FileEntry {
                    path: format!(
                        "{i:05}-{:x}/n\u{e3}o-{:x}.md",
                        rng.next() % 1000,
                        rng.next() % 1000
                    ),
                    class: [Class::Vault, Class::Config, Class::Secret][(rng.next() % 3) as usize],
                    blob: rng.hash(),
                    size: rng.next(),
                    sha256: rng.hash(),
                });
            }
            m.files
                .sort_by(|a, b| (a.class, &a.path).cmp(&(b.class, &b.path)));
            assert_eq!(m.validate(), Ok(()), "round {round}");
            let json = m.to_vec().unwrap();
            assert_eq!(
                Manifest::from_slice(&json).as_ref(),
                Ok(&m),
                "round {round}"
            );
            assert_eq!(Manifest::from_slice(&json).unwrap().to_vec().unwrap(), json);
            let sealed = m.seal(&keys(epoch)).unwrap();
            assert_eq!(Manifest::open(&keys(epoch), &sealed.bytes), Ok(m));
        }
    }

    #[test]
    fn random_and_mutated_bytes_never_panic_and_survivors_are_valid() {
        let mut rng = Rng(0xD1B5_4A32_D192_ED03);
        let base = manifest(3, &["a.md", "b/c.md"]).to_vec().unwrap();
        for round in 0..2000u32 {
            let input: Vec<u8> = if round % 2 == 0 {
                let n = (rng.next() % 300) as usize;
                (0..n).map(|_| rng.next() as u8).collect()
            } else {
                let mut b = base.clone();
                for _ in 0..(1 + rng.next() % 3) {
                    let i = (rng.next() as usize) % b.len();
                    b[i] = rng.next() as u8;
                }
                b
            };
            if let Ok(m) = Manifest::from_slice(&input) {
                assert_eq!(m.validate(), Ok(()), "round {round}");
                assert_eq!(Manifest::from_slice(&m.to_vec().unwrap()), Ok(m));
            }
        }
    }

    // ---------- `Debug` sem o nome de arquivo `secret` (P-46 3) ----------

    /// `{:?}` de uma entrada `secret` não mostra o caminho (o nome do arquivo é sensível), mas
    /// mostra a classe e os demais campos; `vault` e `config` continuam com o caminho.
    #[test]
    fn debug_of_a_file_entry_hides_the_path_only_for_the_secret_class() {
        let mut wrong: Vec<String> = Vec::new();
        for (class, hidden) in [
            (Class::Secret, true),
            (Class::Vault, false),
            (Class::Config, false),
        ] {
            let item = FileEntry {
                class,
                ..entry("oauth/token-github.json")
            };
            let text = format!("{item:?}");
            if text.contains("token-github") == hidden {
                wrong.push(format!("{class:?}: caminho {}: {text}", !hidden));
            }
            if hidden && !text.contains("<redacted>") {
                wrong.push(format!("{class:?}: sem <redacted>: {text}"));
            }
            for must in [format!("{class:?}"), "size: 10".to_string()] {
                if !text.contains(&must) {
                    wrong.push(format!("{class:?}: falta {must:?}: {text}"));
                }
            }
            // o `blob` (hash dos bytes cifrados, nome do objeto no armazenamento) aparece em
            // toda classe; o `sha256` (hash do texto claro, sem sal) só fora de `secret`
            let (blob, sha) = (format!("{:?}", h(0xAA)), format!("{:?}", h(0xBB)));
            if !text.contains(&format!("blob: {blob}")) {
                wrong.push(format!("{class:?}: falta o blob: {text}"));
            }
            if text.contains(&format!("sha256: {sha}")) == hidden {
                wrong.push(format!("{class:?}: sha256 {}: {text}", !hidden));
            }
            if hidden && !text.contains("sha256: \"<redacted>\"") {
                wrong.push(format!("{class:?}: sha256 sem <redacted>: {text}"));
            }
            if hidden && text.contains(&sha) {
                wrong.push(format!("{class:?}: o valor do sha256 vazou: {text}"));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// O `Debug` do manifest herda o da entrada: o caminho `secret` some, o do vault fica.
    #[test]
    fn debug_of_a_manifest_hides_secret_paths_and_keeps_the_vault_ones() {
        let mut m = manifest(1, &["notas/diario.md"]);
        m.files.push(FileEntry {
            class: Class::Secret,
            ..entry("oauth/token-github.json")
        });
        let text = format!("{m:?}");
        assert!(!text.contains("token-github"), "{text}");
        assert!(text.contains("notas/diario.md"), "{text}");
        // as duas entradas têm o mesmo `sha256` (`h(0xBB)`): ele aparece uma vez (a do vault) e a
        // do `secret` fica `<redacted>`
        let sha = format!("sha256: {:?}", h(0xBB));
        assert_eq!(text.matches(&sha).count(), 1, "{text}");
        assert_eq!(text.matches("sha256: \"<redacted>\"").count(), 1, "{text}");
    }
}
