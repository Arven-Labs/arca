//! Erros do núcleo. Nenhuma variante carrega segredo nem o conteúdo de um objeto.

/// Erros ao interpretar entrada externa (bytes de objeto, nomes vindos de um backend).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// O objeto não começa com o magic `ARCA`: não é um objeto da arca.
    #[error("not an arca object (bad magic)")]
    BadMagic,
    /// Menos bytes do que o cabeçalho exige.
    #[error("object truncated: header needs {needed} bytes, got {got}")]
    Truncated { needed: usize, got: usize },
    /// `format_version` que esta versão não conhece: recusa, nunca interpreta parcialmente.
    #[error("unknown format_version {0}")]
    UnknownFormatVersion(u16),
    /// `alg` desconhecido.
    #[error("unknown alg {0}")]
    UnknownAlg(u8),
    /// `kind` desconhecido.
    #[error("unknown object kind {0}")]
    UnknownKind(u8),
    /// Falha de autenticação ao decifrar: chave errada, objeto adulterado ou corpo curto demais.
    /// Sem detalhe de propósito, para não servir de oráculo.
    #[error("decryption failed")]
    Decrypt,
    /// A cifra recusou a entrada (grande demais para o algoritmo).
    #[error("encryption failed")]
    Encrypt,
    /// O objeto não é do tipo que o chamador esperava.
    #[error("object kind does not match the expected kind")]
    KindMismatch,
    /// O objeto foi cifrado numa época diferente da das chaves usadas.
    #[error("key epoch {found} does not match expected epoch {expected}")]
    WrongKeyEpoch { found: u32, expected: u32 },
    /// O sistema operacional não forneceu bytes aleatórios; nunca se usa um nonce fraco.
    #[error("operating system random number generator failed")]
    Random,
    /// A chave nova deriva as mesmas subchaves da época atual: rotacionar com a mesma chave
    /// mantém o acesso de quem a tem (ADR 0018, item 4). Sem detalhe de propósito.
    #[error("the new vault key derives the same subkeys as the current epoch")]
    KeyNotRotated,
    /// A época atual é a maior possível: não há época seguinte.
    #[error("key epoch overflow: there is no next epoch")]
    EpochOverflow,
    /// Nome de objeto fora do formato `<kind>/<64 hex minúsculos>`.
    #[error("invalid object id")]
    InvalidObjectId,
    /// Corpo de manifest malformado ou fora das regras. O motivo é fixo e nunca repete
    /// trecho da entrada (que pode ter nomes de arquivo).
    #[error("invalid manifest: {0}")]
    InvalidManifest(&'static str),
    /// O JSON do manifest passaria de `MAX_MANIFEST_JSON_BYTES`: a escrita (`to_vec`, `seal`) e a
    /// pré-checagem do `snapshot` (`ensure_fits`) recusam. O texto diz o que a pessoa pode fazer.
    /// Tipada (e não um `InvalidManifest` com frase fixa) para quem trata o erro não comparar
    /// texto (arca, P-45 (3), itens 4 e 5). **Não diz que nada foi gravado:** ela sai da
    /// pré-checagem do passo 3b (antes de qualquer `put`) e, no caso raro em que a projeção
    /// diverge da lista final (um tamanho que cruzou uma casa decimal entre as passadas), do
    /// `seal` final, depois dos blobs. **Não cobre a leitura:** um manifest grande demais LIDO do
    /// armazenamento (`Manifest::from_slice`) continua `InvalidManifest("too large")`.
    #[error("invalid manifest: {}", crate::manifest::MANIFEST_TOO_LARGE_TO_WRITE)]
    ManifestTooLarge,
    /// O mesmo erro quando quem estoura é a FUSÃO de duas pontas (`merge`): o texto não promete a
    /// saída de apagar arquivos, que o `merge` não tem.
    #[error("invalid manifest: {}", crate::manifest::MERGED_MANIFEST_TOO_LARGE)]
    MergedManifestTooLarge,
    /// Caminho de arquivo recusado. O motivo é fixo e nunca repete o caminho.
    #[error("invalid path: {0}")]
    InvalidPath(&'static str),
}
