"""Vetor independente do seal da arca: so biblioteca padrao (rode com `python3 -I seal_independente.py`).

Gera os valores fixados pelo teste `sealed_object_matches_an_independent_implementation`
(`crates/arca-core/src/crypto.rs`). Se o formato ou a derivacao mudar de proposito, rode de novo
e atualize o teste e este arquivo juntos.

HChaCha20 + ChaCha20-Poly1305 (RFC 8439) -> XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha),
HKDF-SHA256 (RFC 5869) por hmac/hashlib. O layout do cabecalho e o `info` do HKDF seguem
`project/SPEC-TECNICA.md` 5.1 e 5.2 (conferidos contra o codigo em 2026-12-09, P-46 4).

Limites: so as primitivas sao independentes do codigo Rust; nao cobre `seal` (nonce aleatorio),
`ObjectId::of`.
"""
import hashlib
import hmac
import struct

M = 0xFFFFFFFF


def rotl(x, n):
    return ((x << n) & M) | (x >> (32 - n))


def qr(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & M; s[d] = rotl(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & M; s[b] = rotl(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & M; s[d] = rotl(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & M; s[b] = rotl(s[b] ^ s[c], 7)


def rounds(s):
    for _ in range(10):
        qr(s, 0, 4, 8, 12); qr(s, 1, 5, 9, 13); qr(s, 2, 6, 10, 14); qr(s, 3, 7, 11, 15)
        qr(s, 0, 5, 10, 15); qr(s, 1, 6, 11, 12); qr(s, 2, 7, 8, 13); qr(s, 3, 4, 9, 14)


CONST = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]


def chacha_block(key, counter, nonce12):
    init = CONST + list(struct.unpack("<8I", key)) + [counter] + list(struct.unpack("<3I", nonce12))
    s = init[:]
    rounds(s)
    return struct.pack("<16I", *[(s[i] + init[i]) & M for i in range(16)])


def hchacha20(key, nonce16):
    s = CONST + list(struct.unpack("<8I", key)) + list(struct.unpack("<4I", nonce16))
    rounds(s)
    return struct.pack("<8I", *(s[0:4] + s[12:16]))


def chacha_xor(key, counter, nonce12, data):
    out = bytearray()
    for i in range(0, len(data), 64):
        ks = chacha_block(key, counter + i // 64, nonce12)
        out += bytes(a ^ b for a, b in zip(data[i:i + 64], ks))
    return bytes(out)


def poly1305(key, msg):
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:], "little")
    p = (1 << 130) - 5
    acc = 0
    for i in range(0, len(msg), 16):
        blk = msg[i:i + 16]
        acc = ((acc + int.from_bytes(blk + b"\x01", "little")) * r) % p
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def pad16(b):
    return b"\x00" * (-len(b) % 16)


def xchacha_seal(key, nonce24, aad, pt):
    subkey = hchacha20(key, nonce24[:16])
    n12 = b"\x00" * 4 + nonce24[16:]
    otk = chacha_block(subkey, 0, n12)[:32]
    ct = chacha_xor(subkey, 1, n12, pt)
    mac = aad + pad16(aad) + ct + pad16(ct) + struct.pack("<QQ", len(aad), len(ct))
    return ct, poly1305(otk, mac)


def hkdf32(ikm, salt, info):
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()  # 1 bloco = 32 bytes


# SPEC-TECNICA 5.1: magic "ARCA", format_version u16 BE (1), alg u8 (1 = xchacha20poly1305),
# kind u8 (1 = blob, 2 = manifest), key_epoch u32 BE, nonce 24 bytes; o cabecalho inteiro e o AAD.
KIND = {"blob": 1, "manifest": 2}


def header(kind, epoch, nonce):
    h = b"ARCA" + struct.pack(">H", 1) + bytes([1]) + bytes([KIND[kind]]) + struct.pack(">I", epoch) + nonce
    assert len(h) == 36
    return h


def seal(vault_key, kind, epoch, nonce, pt):
    # SPEC-TECNICA 5.2: salt "arca", info "arca/v1/<tipo>/<epoca em decimal>"
    sub = hkdf32(vault_key, b"arca", f"arca/v1/{kind}/{epoch}".encode())
    h = header(kind, epoch, nonce)
    ct, tag = xchacha_seal(sub, nonce, h, pt)
    return sub, h + ct + tag


if __name__ == "__main__":
    # 1. validacao contra draft-irtf-cfrg-xchacha A.3.1
    pt = bytes.fromhex(
        "4c616469657320616e642047656e746c656d656e206f662074686520636c6173"
        "73206f66202739393a204966204920636f756c64206f6666657220796f75206f"
        "6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73"
        "637265656e20776f756c642062652069742e")
    aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    key = bytes.fromhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
    nonce = bytes.fromhex("404142434445464748494a4b4c4d4e4f5051525354555657")
    exp_ct = bytes.fromhex(
        "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb"
        "731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452"
        "2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9"
        "21f9664c97637da9768812f615c68b13b52e")
    exp_tag = bytes.fromhex("c0875924c1c7987947deafd8780acf49")
    ct, tag = xchacha_seal(key, nonce, aad, pt)
    assert ct == exp_ct and tag == exp_tag, "XChaCha20-Poly1305 NAO bate com o draft A.3.1"
    print("OK: XChaCha20-Poly1305 (HChaCha20 incluso) bate com o draft A.3.1")

    # 2. validacao do HKDF contra os vetores do teste epoch_keys_match_an_independent_hkdf_implementation
    vk = bytes(range(32))
    assert hkdf32(vk, b"arca", b"arca/v1/blob/0").hex() == "b085be706ec9201886fe58de820b3247b417ae27c7059460e85b601272a1e8fb"
    assert hkdf32(vk, b"arca", b"arca/v1/manifest/0").hex() == "40e1ca4f0ca1f84ed84ced88fa5814f72fb76baa41ecb17f3369fe7f12c28612"
    assert hkdf32(vk, b"arca", b"arca/v1/blob/1").hex() == "356c8d91876b2117e9e771e359ef8633044ce13672162ab47f4d777f14ad3f43"
    print("OK: HKDF bate com os vetores do teste epoch_keys_match_an_independent_hkdf_implementation")

    # 3. vetores de `sealed_object_matches_an_independent_implementation`
    cases = [
        ("manifest", 0, bytes(0xA0 + i for i in range(24)), b"arca manifest vector"),
        ("blob", 0x01020304, bytes(0xC0 + i for i in range(24)), b"arca blob vector: 0123456789 and a bit more than one block of text."),
        # bordas de bloco (P-46 4): vazio, um bloco do Poly1305 (16) e um do ChaCha20 (64)
        ("blob", 1, bytes(0x10 + i for i in range(24)), b""),
        ("blob", 1, bytes(0x40 + i for i in range(24)), b"0123456789abcdef"),
        ("blob", 1, bytes(0x70 + i for i in range(24)), b"0123456789abcdef" * 4),
        # 320 bytes: passa dos 4 blocos que o backend AVX2 do ChaCha20 processa juntos
        ("blob", 1, bytes(0x20 + i for i in range(24)), b"0123456789abcdef" * 20),
    ]
    for kind, epoch, n, p in cases:
        sub, out = seal(vk, kind, epoch, n, p)
        print(f"--- {kind} epoch {epoch} (info arca/v1/{kind}/{epoch})")
        print("subkey ", sub.hex())
        print("header ", out[:36].hex())
        print("body   ", out[36:].hex())
        print("total  ", len(out), "bytes; pt", len(p))
        print("full   ", out.hex())
