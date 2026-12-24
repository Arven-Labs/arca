//! Contrato da verificação do token de entitlement (ADR 0019 item 4, ADR 0009 do arven).
//!
//! As chaves Ed25519 deste arquivo são públicas e só de teste, geradas com `openssl`: ver
//! o P-54 em `project/PENDING.md`.

use arca_gateway::account::AccountId;
use arca_gateway::token::{
    ConfigError, Entitlement, Recusa, Scope, Verifier, CLOCK_LEEWAY_SECS, MAX_LIFETIME_SECS,
    MAX_TOKEN_BYTES, TOKEN_TYP,
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use jsonwebtoken::{Algorithm, EncodingKey};
use serde_json::{json, Value};
use std::collections::HashMap;

const AUD: &str = "arca-backup-staging";
const ISS: &str = "https://arven.example";
const NOW: u64 = 1_800_000_000;
const SUB: &str = "0190f3a2-7c1b-7d2e-8a3f-4b5c6d7e8f90";

const PRIV1: &str = "302e020100300506032b657004220420cc80ae07ef9d56c87caf2235b2237c955fe0a18cfa6604693bee201d2e73aadc";
const PUB1: &str = "a1037dc94fb551c60fe40fb77c4b8f92c554f952026e9339094c5819024c3192";
const PRIV2: &str = "302e020100300506032b657004220420852ce8644f426132a8c7505de92676e968dc09ac720cec1f87093118e997e6e3";
const PUB2: &str = "e2c75b9e22b7fee576b30b93572deb302e1a10573aaf5b72e5baa83f045697d1";

fn unhex(text: &str) -> Vec<u8> {
    let digit = |c: u8| match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => panic!("hex inválido"),
    };
    text.as_bytes()
        .chunks(2)
        .map(|pair| (digit(pair[0]) << 4) | digit(pair[1]))
        .collect()
}

fn key32(hex: &str) -> [u8; 32] {
    unhex(hex).try_into().expect("32 bytes")
}

fn signing_key(priv_hex: &str) -> EncodingKey {
    EncodingKey::from_ed_der(&unhex(priv_hex))
}

fn default_header() -> Value {
    json!({ "alg": "EdDSA", "typ": TOKEN_TYP, "kid": "k1" })
}

fn claims(agora: u64) -> Value {
    json!({
        "iss": ISS,
        "aud": AUD,
        "sub": SUB,
        "exp": agora + 1800,
        "nbf": agora,
        "iat": agora,
        "scope": "backup:rw",
        "cota": 10_000_000u64,
    })
}

fn sign_segments(header_b64: &str, payload_b64: &str, priv_hex: &str) -> String {
    let signing_input = format!("{header_b64}.{payload_b64}");
    let signature = jsonwebtoken::crypto::sign(
        signing_input.as_bytes(),
        &signing_key(priv_hex),
        Algorithm::EdDSA,
    )
    .unwrap();
    format!("{signing_input}.{signature}")
}

fn token_from_raw(header_json: &str, claims_json: &str, priv_hex: &str) -> String {
    let header_b64 = URL_SAFE_NO_PAD.encode(header_json.as_bytes());
    let payload_b64 = URL_SAFE_NO_PAD.encode(claims_json.as_bytes());
    sign_segments(&header_b64, &payload_b64, priv_hex)
}

fn token_from(header: &Value, claims: &Value, priv_hex: &str) -> String {
    token_from_raw(&header.to_string(), &claims.to_string(), priv_hex)
}

fn valid_token() -> String {
    token_from(&default_header(), &claims(NOW), PRIV1)
}

fn token_with_claim(name: &str, value: Value) -> String {
    let mut payload = claims(NOW);
    payload[name] = value;
    token_from(&default_header(), &payload, PRIV1)
}

fn token_without_claim(name: &str) -> String {
    let mut payload = claims(NOW);
    let _ = payload.as_object_mut().unwrap().remove(name);
    token_from(&default_header(), &payload, PRIV1)
}

fn verifier() -> Verifier {
    Verifier::new(AUD, ISS, [("k1".to_string(), key32(PUB1))]).unwrap()
}

fn expect_err(token: &str, agora: u64) -> Recusa {
    verifier()
        .verify(token, agora)
        .expect_err("o token deveria ser recusado")
}

#[test]
fn valid_token_returns_entitlement_and_time_boundaries_pass() {
    let token = valid_token();
    assert_eq!(
        verifier().verify(&token, NOW).unwrap(),
        Entitlement {
            account_id: AccountId::parse(SUB).unwrap(),
            scope: Scope::BackupRw,
            cota: 10_000_000,
            exp: NOW + 1800,
        }
    );

    // `exp` exatamente em `agora + 3600` é aceito; `nbf`/`iat` exatamente em `agora + 60` também.
    let mut payload = claims(NOW);
    payload["exp"] = json!(NOW + MAX_LIFETIME_SECS);
    payload["nbf"] = json!(NOW + CLOCK_LEEWAY_SECS);
    payload["iat"] = json!(NOW + CLOCK_LEEWAY_SECS);
    let token = token_from(&default_header(), &payload, PRIV1);
    assert!(verifier().verify(&token, NOW).is_ok());

    // Conta cancelada: `backup:ro` com cota 0 é um token válido.
    let mut payload = claims(NOW);
    payload["scope"] = json!("backup:ro");
    payload["cota"] = json!(0);
    let token = token_from(&default_header(), &payload, PRIV1);
    let entitlement = verifier().verify(&token, NOW).unwrap();
    assert_eq!(entitlement.scope, Scope::BackupRo);
    assert_eq!(entitlement.cota, 0);
    assert!(!entitlement.scope.can_write());
    assert!(!format!("{entitlement:?}").contains(SUB));
}

#[test]
fn exp_is_strict_and_lifetime_is_capped() {
    for (name, exp, esperado) in [
        ("expirado no instante exp", NOW, Recusa::Expired),
        ("expirado antes", NOW - 1, Recusa::Expired),
        (
            "vida maior que 1 h",
            NOW + MAX_LIFETIME_SECS + 1,
            Recusa::TooLongLived,
        ),
    ] {
        let token = token_with_claim("exp", json!(exp));
        assert_eq!(expect_err(&token, NOW), esperado, "{name}");
    }
    let token = token_with_claim("exp", json!(NOW + MAX_LIFETIME_SECS));
    assert!(verifier().verify(&token, NOW).is_ok());
}

#[test]
fn nbf_and_iat_have_sixty_second_leeway() {
    let nbf = token_with_claim("nbf", json!(NOW + CLOCK_LEEWAY_SECS + 1));
    assert_eq!(
        expect_err(&nbf, NOW),
        Recusa::ClockSkew {
            claim: "nbf",
            delta_secs: CLOCK_LEEWAY_SECS + 1,
        }
    );
    let iat = token_with_claim("iat", json!(NOW + CLOCK_LEEWAY_SECS + 1));
    assert_eq!(
        expect_err(&iat, NOW),
        Recusa::ClockSkew {
            claim: "iat",
            delta_secs: CLOCK_LEEWAY_SECS + 1,
        }
    );
    let mut payload = claims(NOW);
    payload["nbf"] = json!(NOW + CLOCK_LEEWAY_SECS);
    payload["iat"] = json!(NOW + CLOCK_LEEWAY_SECS);
    let token = token_from(&default_header(), &payload, PRIV1);
    assert!(verifier().verify(&token, NOW).is_ok());
}

#[test]
fn header_is_checked_strictly() {
    let mut cases: Vec<(&str, Value, Recusa)> = Vec::new();
    let mut wrong_typ = default_header();
    wrong_typ["typ"] = json!("JWT");
    cases.push(("typ diferente", wrong_typ, Recusa::BadHeader));
    let mut no_typ = default_header();
    let _ = no_typ.as_object_mut().unwrap().remove("typ");
    cases.push(("sem typ", no_typ, Recusa::BadHeader));
    let mut no_alg = default_header();
    let _ = no_alg.as_object_mut().unwrap().remove("alg");
    cases.push(("sem alg", no_alg, Recusa::BadHeader));
    let mut null_alg = default_header();
    null_alg["alg"] = Value::Null;
    cases.push(("alg null", null_alg, Recusa::BadHeader));
    let mut hs256 = default_header();
    hs256["alg"] = json!("HS256");
    cases.push(("alg HS256", hs256, Recusa::BadHeader));
    let mut none = default_header();
    none["alg"] = json!("none");
    cases.push(("alg none", none, Recusa::BadHeader));
    let mut no_kid = default_header();
    let _ = no_kid.as_object_mut().unwrap().remove("kid");
    cases.push(("sem kid", no_kid, Recusa::BadHeader));
    let mut empty_kid = default_header();
    empty_kid["kid"] = json!("");
    cases.push(("kid vazio", empty_kid, Recusa::BadHeader));
    let mut unknown_kid = default_header();
    unknown_kid["kid"] = json!("outro");
    cases.push(("kid desconhecido", unknown_kid, Recusa::UnknownKey));
    for (name, key, value) in [
        ("jwk", "jwk", json!({})),
        ("jku", "jku", json!("https://exemplo")),
        ("x5u", "x5u", json!("https://exemplo")),
        ("x5c", "x5c", json!([])),
        ("x5t", "x5t", json!("abc")),
        ("x5t#S256", "x5t#S256", json!("abc")),
        ("crit vazio", "crit", json!([])),
        ("crit não vazio", "crit", json!(["exp"])),
        ("b64 falso", "b64", json!(false)),
        ("b64 verdadeiro", "b64", json!(true)),
        ("enc", "enc", json!("A128GCM")),
        ("zip", "zip", json!("DEF")),
    ] {
        let mut header = default_header();
        header[key] = value;
        cases.push((name, header, Recusa::BadHeader));
    }
    for (name, key) in [
        ("crit null", "crit"),
        ("b64 null", "b64"),
        ("jwk null", "jwk"),
        ("jku null", "jku"),
        ("x5u null", "x5u"),
        ("x5c null", "x5c"),
        ("x5t null", "x5t"),
        ("x5t#S256 null", "x5t#S256"),
        ("enc null", "enc"),
        ("zip null", "zip"),
    ] {
        let mut header = default_header();
        header[key] = Value::Null;
        cases.push((name, header, Recusa::BadHeader));
    }

    let mut failures = Vec::new();
    for (name, header, esperado) in cases {
        let token = token_from(&header, &claims(NOW), PRIV1);
        let got = verifier().verify(&token, NOW);
        if got.as_ref().err() != Some(&esperado) {
            failures.push(format!("{name}: esperado Err({esperado:?}), veio {got:?}"));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn duplicate_header_key_keeps_the_last_value() {
    // O JSON é decodificado para `Value` (o último vence) e a assinatura cobre os bytes
    // crus; não há dois parsers. Fixa o comportamento documentado (RFC 7515 §4).
    let header = format!(r#"{{"alg":"none","alg":"EdDSA","typ":"{TOKEN_TYP}","kid":"k1"}}"#);
    let token = token_from_raw(&header, &claims(NOW).to_string(), PRIV1);
    assert!(verifier().verify(&token, NOW).is_ok());

    // Presença continua recusada mesmo quando a última ocorrência não tem o campo proibido.
    let header =
        format!(r#"{{"crit":null,"crit":[],"alg":"EdDSA","typ":"{TOKEN_TYP}","kid":"k1"}}"#);
    let token = token_from_raw(&header, &claims(NOW).to_string(), PRIV1);
    assert_eq!(expect_err(&token, NOW), Recusa::BadHeader);
}

#[test]
fn signature_must_match_exact_signing_input() {
    // Outra chave privada, mas o cabeçalho diz `k1`: a assinatura não confere com a pública 1.
    let wrong_key = token_from(&default_header(), &claims(NOW), PRIV2);
    assert_eq!(expect_err(&wrong_key, NOW), Recusa::BadSignature);

    // Assinatura adulterada (o `verify` do jsonwebtoken devolve `Ok(false)`; a recusa é nossa).
    let token = valid_token();
    let (prefix, signature) = token.rsplit_once('.').unwrap();
    let mut bytes = signature.as_bytes().to_vec();
    bytes[0] = if bytes[0] == b'A' { b'B' } else { b'A' };
    let tampered = format!("{prefix}.{}", String::from_utf8(bytes).unwrap());
    assert_eq!(expect_err(&tampered, NOW), Recusa::BadSignature);

    // Payload trocado mantendo a assinatura original.
    let mut payload = claims(NOW);
    payload["cota"] = json!(1);
    let other_payload = URL_SAFE_NO_PAD.encode(payload.to_string().as_bytes());
    let header_b64 = token.split('.').next().unwrap();
    let tampered = format!("{header_b64}.{other_payload}.{signature}");
    assert_eq!(expect_err(&tampered, NOW), Recusa::BadSignature);

    // A assinatura é conferida antes de decodificar/validar as claims: token expirado ou
    // com payload inválido assinado com a chave errada dá BadSignature, não Expired/BadPayload.
    let mut expired = claims(NOW);
    expired["exp"] = json!(NOW);
    let expired_wrong_key = token_from(&default_header(), &expired, PRIV2);
    assert_eq!(expect_err(&expired_wrong_key, NOW), Recusa::BadSignature);
    let malformed_wrong_key = sign_segments(
        &URL_SAFE_NO_PAD.encode(default_header().to_string().as_bytes()),
        &URL_SAFE_NO_PAD.encode(b"nao e json"),
        PRIV2,
    );
    assert_eq!(expect_err(&malformed_wrong_key, NOW), Recusa::BadSignature);
}

#[test]
fn malformed_shapes_are_refused() {
    let too_long = "a".repeat(MAX_TOKEN_BYTES + 1);
    let exact_cap = "a".repeat(MAX_TOKEN_BYTES);
    let header_b64 = URL_SAFE_NO_PAD.encode(default_header().to_string().as_bytes());
    let payload_b64 = URL_SAFE_NO_PAD.encode(claims(NOW).to_string().as_bytes());
    let header_not_json =
        sign_segments(&URL_SAFE_NO_PAD.encode(b"nao e json"), &payload_b64, PRIV1);
    let header_not_object = sign_segments(&URL_SAFE_NO_PAD.encode(b"[]"), &payload_b64, PRIV1);
    let payload_not_json =
        sign_segments(&header_b64, &URL_SAFE_NO_PAD.encode(b"nao e json"), PRIV1);
    let mut missing_exp = claims(NOW);
    let _ = missing_exp.as_object_mut().unwrap().remove("exp");
    let mut float_exp = claims(NOW);
    float_exp["exp"] = json!(1.5);
    let mut string_cota = claims(NOW);
    string_cota["cota"] = json!("10");
    let mut negative_cota = claims(NOW);
    negative_cota["cota"] = json!(-1);
    let array_payload = json!(["nao", "e", "objeto"]);

    let cases: Vec<(&str, String, Recusa)> = vec![
        ("vazio", String::new(), Recusa::Malformed),
        ("sem pontos", "abc".to_string(), Recusa::Malformed),
        ("dois segmentos", "a.b".to_string(), Recusa::Malformed),
        ("quatro segmentos", "a.b.c.d".to_string(), Recusa::Malformed),
        ("segmento vazio", "..".to_string(), Recusa::Malformed),
        ("padding", "YQ==.YQ.YQ".to_string(), Recusa::Malformed),
        (
            "caractere fora do base64url",
            "Y+Q.YQ.YQ".to_string(),
            Recusa::Malformed,
        ),
        ("barra", "Y/Q.YQ.YQ".to_string(), Recusa::Malformed),
        (
            "tamanho mod 4 = 1",
            "A.YQ.YQ".to_string(),
            Recusa::Malformed,
        ),
        (
            "no teto exato, um segmento só",
            exact_cap,
            Recusa::Malformed,
        ),
        ("acima do teto", too_long, Recusa::TooLong),
        ("cabeçalho não JSON", header_not_json, Recusa::BadHeader),
        ("cabeçalho não objeto", header_not_object, Recusa::BadHeader),
        ("payload não JSON", payload_not_json, Recusa::BadPayload),
        (
            "sem exp",
            token_from(&default_header(), &missing_exp, PRIV1),
            Recusa::BadPayload,
        ),
        ("sem nbf", token_without_claim("nbf"), Recusa::BadPayload),
        ("sem iat", token_without_claim("iat"), Recusa::BadPayload),
        (
            "exp float",
            token_from(&default_header(), &float_exp, PRIV1),
            Recusa::BadPayload,
        ),
        (
            "cota string",
            token_from(&default_header(), &string_cota, PRIV1),
            Recusa::BadPayload,
        ),
        (
            "cota negativa",
            token_from(&default_header(), &negative_cota, PRIV1),
            Recusa::BadPayload,
        ),
        (
            "payload array",
            token_from(&default_header(), &array_payload, PRIV1),
            Recusa::BadPayload,
        ),
    ];

    let mut failures = Vec::new();
    for (name, token, esperado) in cases {
        let got = verifier().verify(&token, NOW);
        if got.as_ref().err() != Some(&esperado) {
            failures.push(format!("{name}: esperado Err({esperado:?}), veio {got:?}"));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn claims_are_strict() {
    let mut failures = Vec::new();

    let mut check = |name: &str, token: &str, esperado: Recusa| {
        let got = verifier().verify(token, NOW);
        if got.as_ref().err() != Some(&esperado) {
            failures.push(format!("{name}: esperado Err({esperado:?}), veio {got:?}"));
        }
    };

    check(
        "iss diferente",
        &token_with_claim("iss", json!("https://outro.example")),
        Recusa::BadIssuer,
    );
    check(
        "iss array",
        &token_with_claim("iss", json!([ISS])),
        Recusa::BadPayload,
    );
    check("sem iss", &token_without_claim("iss"), Recusa::BadPayload);
    check(
        "aud diferente",
        &token_with_claim("aud", json!("outro-aud")),
        Recusa::BadAudience,
    );
    check(
        "aud array",
        &token_with_claim("aud", json!([AUD])),
        Recusa::BadPayload,
    );
    check("sem aud", &token_without_claim("aud"), Recusa::BadPayload);
    check("sem sub", &token_without_claim("sub"), Recusa::BadPayload);

    let mut wrong_hyphen = SUB.as_bytes().to_vec();
    wrong_hyphen.swap(7, 8);
    let sub_cases = [
        ("maiúsculo", SUB.to_uppercase()),
        ("sem hífens", SUB.replace('-', "")),
        (
            "hífen fora do lugar",
            String::from_utf8(wrong_hyphen).unwrap(),
        ),
        ("versão 4", SUB.replacen("7d2e", "4d2e", 1)),
        ("variante c", SUB.replacen("8a3f", "ca3f", 1)),
        ("curto", SUB[..35].to_string()),
        ("com chaves", format!("{{{SUB}}}")),
    ];
    for (name, value) in sub_cases {
        check(
            &format!("sub {name}"),
            &token_with_claim("sub", json!(value)),
            Recusa::BadClaim("sub"),
        );
    }
    check(
        "sub array",
        &token_with_claim("sub", json!([SUB])),
        Recusa::BadPayload,
    );
    check(
        "sub número",
        &token_with_claim("sub", json!(42)),
        Recusa::BadPayload,
    );

    check(
        "scope desconhecido",
        &token_with_claim("scope", json!("admin")),
        Recusa::BadClaim("scope"),
    );
    check(
        "scope array",
        &token_with_claim("scope", json!(["backup:rw"])),
        Recusa::BadPayload,
    );
    check(
        "sem scope",
        &token_without_claim("scope"),
        Recusa::BadPayload,
    );
    check(
        "cota acima de i64::MAX",
        &token_with_claim("cota", json!((i64::MAX as u64) + 1)),
        Recusa::BadClaim("cota"),
    );

    let max_cota = token_with_claim("cota", json!(i64::MAX));
    let entitlement = verifier().verify(&max_cota, NOW).unwrap();
    assert_eq!(entitlement.cota, i64::MAX as u64);

    let mut extra = claims(NOW);
    extra["campo_do_futuro"] = json!({ "x": 1 });
    let token = token_from(&default_header(), &extra, PRIV1);
    assert!(
        verifier().verify(&token, NOW).is_ok(),
        "claim desconhecida não derruba"
    );

    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn account_id_parser_accepts_only_canonical_uuid_v7() {
    let valid = [
        "0190f3a2-7c1b-7d2e-8a3f-4b5c6d7e8f90",
        "0190f3a2-7c1b-7d2e-9a3f-4b5c6d7e8f90",
        "0190f3a2-7c1b-7d2e-aa3f-4b5c6d7e8f90",
        "0190f3a2-7c1b-7d2e-b93f-4b5c6d7e8f90",
    ];
    for text in valid {
        let parsed = AccountId::parse(text).expect("UUID v7 canônico");
        assert_eq!(parsed.as_str(), text);
        assert!(
            !format!("{parsed:?}").contains(text),
            "Debug do AccountId não pode mostrar o sub"
        );
    }
    let invalid = [
        "",
        "0190f3a2-7c1b-4d2e-8a3f-4b5c6d7e8f90",
        "0190f3a2-7c1b-7d2e-ca3f-4b5c6d7e8f90",
        "0190F3A2-7C1B-7D2E-8A3F-4B5C6D7E8F90",
        "0190f3a27c1b7d2e8a3f4b5c6d7e8f90",
        "{0190f3a2-7c1b-7d2e-8a3f-4b5c6d7e8f90}",
        "0190f3a2-7c1b-7d2e-8a3f-4b5c6d7e8f9",
        "0190f3a2-7c1b-7d2e-8a3f-4b5c6d7e8f9g",
    ];
    let mut accepted = Vec::new();
    for text in invalid {
        if AccountId::parse(text).is_some() {
            accepted.push(text);
        }
    }
    assert!(
        accepted.is_empty(),
        "formas não canônicas aceitas: {accepted:?}"
    );
}

#[test]
fn verifier_config_rejects_bad_settings() {
    let empty_keys = std::iter::empty::<(String, [u8; 32])>();
    assert_eq!(
        Verifier::new(AUD, ISS, empty_keys).unwrap_err(),
        ConfigError::EmptyKeys
    );
    assert_eq!(
        Verifier::new("", ISS, [("k1".to_string(), key32(PUB1))]).unwrap_err(),
        ConfigError::InvalidAudience
    );
    assert_eq!(
        Verifier::new("a\u{0}", ISS, [("k1".to_string(), key32(PUB1))]).unwrap_err(),
        ConfigError::InvalidAudience
    );
    assert_eq!(
        Verifier::new(AUD, "", [("k1".to_string(), key32(PUB1))]).unwrap_err(),
        ConfigError::InvalidIssuer
    );
    assert_eq!(
        Verifier::new(AUD, "iss\n", [("k1".to_string(), key32(PUB1))]).unwrap_err(),
        ConfigError::InvalidIssuer
    );
    for bad_kid in [String::new(), "a".repeat(129), "k\n1".to_string()] {
        assert_eq!(
            Verifier::new(AUD, ISS, [(bad_kid, key32(PUB1))]).unwrap_err(),
            ConfigError::InvalidKid
        );
    }
    assert_eq!(
        Verifier::new(
            AUD,
            ISS,
            [
                ("k1".to_string(), key32(PUB1)),
                ("k1".to_string(), key32(PUB2))
            ]
        )
        .unwrap_err(),
        ConfigError::DuplicateKid
    );

    // Duas chaves no mapa: uma token assinado com a segunda e `kid` k2 vale.
    let verifier = Verifier::new(
        AUD,
        ISS,
        [
            ("k1".to_string(), key32(PUB1)),
            ("k2".to_string(), key32(PUB2)),
        ],
    )
    .unwrap();
    let mut header = default_header();
    header["kid"] = json!("k2");
    let token = token_from(&header, &claims(NOW), PRIV2);
    assert!(verifier.verify(&token, NOW).is_ok());
}

#[test]
fn recusa_display_does_not_echo_token_or_subject() {
    let token = token_from(&default_header(), &claims(NOW), PRIV2);
    let err = verifier().verify(&token, NOW).unwrap_err();
    let text = err.to_string();
    assert!(!text.contains(&token));
    assert!(!text.contains(SUB));
    assert!(!text.contains("k1"));

    let variants = [
        Recusa::TooLong,
        Recusa::Malformed,
        Recusa::BadHeader,
        Recusa::UnknownKey,
        Recusa::BadSignature,
        Recusa::BadPayload,
        Recusa::BadIssuer,
        Recusa::BadAudience,
        Recusa::BadClaim("sub"),
        Recusa::Expired,
        Recusa::TooLongLived,
        Recusa::ClockSkew {
            claim: "nbf",
            delta_secs: 61,
        },
    ];
    let mut failures = Vec::new();
    for recusa in variants {
        let text = recusa.to_string();
        if text.is_empty() || text.contains(SUB) || text.contains("k1") || text.contains(&token) {
            failures.push(format!("{recusa:?} -> {text:?}"));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn verify_claiming_returns_signed_account_only_after_the_signature() {
    let v = verifier();
    let ok = valid_token();
    let (account, result) = v.verify_claiming(&ok, NOW);
    assert_eq!(account, Some(AccountId::parse(SUB).unwrap()));
    assert!(result.is_ok());

    // Token vencido: a assinatura e o `sub` valem; o resultado ainda é `Err`.
    let mut payload = claims(NOW);
    payload["exp"] = json!(NOW - 1);
    let expired = token_from(&default_header(), &payload, PRIV1);
    let (account, result) = v.verify_claiming(&expired, NOW);
    assert_eq!(account, Some(AccountId::parse(SUB).unwrap()));
    assert_eq!(result, Err(Recusa::Expired));

    // Assinatura errada, token malformado e `sub` inválido não devolvem conta.
    let wrong = token_from(&default_header(), &claims(NOW), PRIV2);
    assert_eq!(v.verify_claiming(&wrong, NOW).0, None);
    assert_eq!(v.verify_claiming("garbage", NOW).0, None);
    let mut payload = claims(NOW);
    payload["sub"] = json!("not-a-uuid");
    let bad_sub = token_from(&default_header(), &payload, PRIV1);
    assert_eq!(v.verify_claiming(&bad_sub, NOW).0, None);

    // `verify` mantém o contrato anterior.
    assert_eq!(v.verify(&ok, NOW), v.verify_claiming(&ok, NOW).1);
}

/// Tokens emitidos para as constantes deste arquivo pelo portal do arven: os literais de
/// `portal/tests/test_issuer.py` de `Arven-Labs/arven`. Nada liga as duas cópias: quem
/// mudar o formato num lado tem de copiar os literais para o outro.
const PORTAL_RW: &str = concat!(
    "eyJhbGciOiJFZERTQSIsImtpZCI6ImsxIiwidHlwIjoiYXJjYS1lbnRpdGxlbWVudCtqd3QifQ.",
    "eyJpc3MiOiJodHRwczovL2FydmVuLmV4YW1wbGUiLCJhdWQiOiJhcmNhLWJhY2t1cC1zdGFnaW5nIiwic3ViIjoi",
    "MDE5MGYzYTItN2MxYi03ZDJlLThhM2YtNGI1YzZkN2U4ZjkwIiwiZXhwIjoxODAwMDAzNTQwLCJuYmYiOjE4MDAw",
    "MDAwMDAsImlhdCI6MTgwMDAwMDAwMCwic2NvcGUiOiJiYWNrdXA6cnciLCJjb3RhIjoxMDAwMDAwMH0.",
    "dgFvLj_AueD0SDUM7gIRdMpxguSCoFIWyiXUuSbTicVUJ5LtiNn2eiCKXk1oBcRxbRYicwNOhoZ7tnHLHMfFBg",
);
const PORTAL_RO: &str = concat!(
    "eyJhbGciOiJFZERTQSIsImtpZCI6ImsxIiwidHlwIjoiYXJjYS1lbnRpdGxlbWVudCtqd3QifQ.",
    "eyJpc3MiOiJodHRwczovL2FydmVuLmV4YW1wbGUiLCJhdWQiOiJhcmNhLWJhY2t1cC1zdGFnaW5nIiwic3ViIjoi",
    "MDE5MGYzYTItN2MxYi03ZDJlLThhM2YtNGI1YzZkN2U4ZjkwIiwiZXhwIjoxODAwMDAzNTQwLCJuYmYiOjE4MDAw",
    "MDAwMDAsImlhdCI6MTgwMDAwMDAwMCwic2NvcGUiOiJiYWNrdXA6cm8iLCJjb3RhIjowfQ.",
    "MwA_KtnvGEn8q4F0cugeSqLd56lEhKibl18GDfamK5FfuUCwwps_2JvIJSgO2PGFukUfZkBX4WJMxTqDiwBWDA",
);

#[test]
fn tokens_of_the_arven_portal_are_accepted_for_their_whole_life() {
    // O portal emite com 3540 s de vida: sobram 60 s para o relógio daqui estar atrasado.
    let exp = NOW + 3540;
    for (token, scope, cota) in [
        (PORTAL_RW, Scope::BackupRw, 10_000_000),
        (PORTAL_RO, Scope::BackupRo, 0),
    ] {
        let entitlement = Entitlement {
            account_id: AccountId::parse(SUB).unwrap(),
            scope,
            cota,
            exp,
        };
        // 60 e 61 literais: mudar as constantes do gateway não pode mover o teste junto
        for agora in [NOW - 60, NOW - 1, NOW, exp - 1] {
            assert_eq!(
                verifier().verify(token, agora),
                Ok(entitlement.clone()),
                "agora = {agora}"
            );
        }
        assert_eq!(expect_err(token, NOW - 61), Recusa::TooLongLived);
        assert_eq!(expect_err(token, exp), Recusa::Expired);
    }
}

/// As oito chaves públicas Ed25519 de ordem pequena (hex, 32 bytes), geradas por
/// `project/vetores/chaves_fracas_ed25519.py`; a ordem é a lexicográfica do hex.
const SMALL_ORDER_KEYS: [&str; 8] = [
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
];

#[test]
fn verifier_config_rejects_small_order_public_keys() {
    let mut accepted = Vec::new();
    for hex in SMALL_ORDER_KEYS {
        match Verifier::new(AUD, ISS, [("k1".to_string(), key32(hex))]) {
            Err(err) if err == ConfigError::WeakKey => {
                if err.to_string() != "token verification key is weak" {
                    accepted.push(format!("{hex}: texto {err}"));
                }
                let encoded = URL_SAFE_NO_PAD.encode(unhex(hex));
                for text in [format!("{err:?}"), err.to_string()] {
                    if text.contains(hex) || text.contains(&encoded) {
                        accepted.push(format!("{hex}: erro ecoou a chave: {text}"));
                    }
                }
            }
            other => accepted.push(format!("{hex}: {other:?}")),
        }
    }
    // Chave fraca ao lado de uma forte, nas duas ordens.
    for keys in [
        vec![
            ("k1".to_string(), key32(PUB1)),
            ("k2".to_string(), key32(SMALL_ORDER_KEYS[0])),
        ],
        vec![
            ("k1".to_string(), key32(SMALL_ORDER_KEYS[0])),
            ("k2".to_string(), key32(PUB1)),
        ],
    ] {
        match Verifier::new(AUD, ISS, keys) {
            Err(ConfigError::WeakKey) => {}
            other => accepted.push(format!("par com chave fraca: {other:?}")),
        }
    }
    assert!(
        accepted.is_empty(),
        "aceitou chave pública de ordem pequena: {accepted:#?}"
    );
}

#[test]
fn verifier_accepts_keys_that_only_resemble_small_order_keys() {
    // O verificador compara os 32 bytes da lista; não decodifica o ponto. Os bytes mutados
    // podem não ser pontos Ed25519 válidos, e isso não muda o que este teste prova. Os únicos
    // pares da lista que diferem em um só byte diferem em 0x01 no byte 0 ou 0x80 no byte 31;
    // nenhum par difere por 0x02, então o XOR de 0x02 nunca vira outra chave da lista.
    let mut refused = Vec::new();
    for hex in SMALL_ORDER_KEYS {
        for position in 0..32 {
            let mut bytes = unhex(hex);
            bytes[position] ^= 0x02;
            let key: [u8; 32] = bytes.try_into().expect("32 bytes");
            if let Err(err) = Verifier::new(AUD, ISS, [("k1".to_string(), key)]) {
                refused.push(format!("{hex} byte {position}: {err:?}"));
            }
        }
    }
    assert!(
        refused.is_empty(),
        "recusou chave que só parece de ordem pequena: {refused:#?}"
    );
}

#[test]
fn gateway_config_rejects_small_order_public_key() {
    use arca_gateway::config::{
        ConfigError as GatewayConfigError, GatewayConfig, ENV_LEDGER_PATH, ENV_LISTEN,
        ENV_S3_ACCESS_KEY_ID, ENV_S3_BUCKET, ENV_S3_ENDPOINT, ENV_S3_REGION,
        ENV_S3_SECRET_ACCESS_KEY, ENV_TOKEN_AUD, ENV_TOKEN_ISS, ENV_TOKEN_KEYS,
    };
    // Pública efêmera (sem privada conhecida no histórico): a config a aceita, fora da denylist
    // de PUB1/PUB2. Não é o antigo par fixo de `config.rs` (P-54, Sessão 233).
    let valid_pub: String = {
        use aws_lc_rs::rand::SystemRandom;
        use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        pair.public_key()
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    };
    let parse = |entries: String| -> Result<GatewayConfig, GatewayConfigError> {
        let map: HashMap<&'static str, String> = [
            (ENV_LISTEN, "127.0.0.1:8443".to_string()),
            (ENV_LEDGER_PATH, "/tmp/arca-ledger.sqlite".to_string()),
            (ENV_TOKEN_ISS, ISS.to_string()),
            (ENV_TOKEN_AUD, AUD.to_string()),
            (ENV_TOKEN_KEYS, entries),
            (ENV_S3_ENDPOINT, "https://s3.example".to_string()),
            (ENV_S3_REGION, "us-west-004".to_string()),
            (ENV_S3_BUCKET, "arca-backup".to_string()),
            (ENV_S3_ACCESS_KEY_ID, "id".to_string()),
            (ENV_S3_SECRET_ACCESS_KEY, "segredo".to_string()),
        ]
        .into_iter()
        .collect();
        GatewayConfig::from_lookup(|name| map.get(name).cloned())
    };
    let entry = |kid: &str, hex: &str| {
        format!(
            "{{\"kid\":\"{kid}\",\"key\":\"{}\"}}",
            URL_SAFE_NO_PAD.encode(unhex(hex))
        )
    };
    let mut wrong = Vec::new();
    // Controle positivo: o mesmo caminho aceita uma chave válida, então a recusa abaixo não é
    // "qualquer entrada vira InvalidTokenConfig".
    if let Err(err) = parse(format!("[{}]", entry("k1", &valid_pub))) {
        wrong.push(format!("controle válido: {err:?}"));
    }
    for hex in SMALL_ORDER_KEYS {
        match parse(format!("[{}]", entry("k1", hex))) {
            Err(GatewayConfigError::InvalidTokenConfig) => {}
            other => wrong.push(format!("{hex}: {other:?}")),
        }
        for entries in [
            format!("[{},{}]", entry("k1", &valid_pub), entry("k2", hex)),
            format!("[{},{}]", entry("k1", hex), entry("k2", &valid_pub)),
        ] {
            match parse(entries) {
                Err(GatewayConfigError::InvalidTokenConfig) => {}
                other => wrong.push(format!("par {hex}: {other:?}")),
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "configuração errou com chave pública de ordem pequena: {wrong:#?}"
    );
}
