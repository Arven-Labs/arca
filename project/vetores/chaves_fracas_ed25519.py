"""Vetor independente das chaves publicas Ed25519 de ordem pequena.

Rode da raiz do repo com `python3 -I project/vetores/chaves_fracas_ed25519.py`.

Gera as oito chaves publicas de ordem pequena (subgrupo de torcao, ordens 1, 2, 4 e 8) que o
`Verifier::new` do `arca-gateway` recusa (`crates/arca-gateway/src/token.rs`,
`SMALL_ORDER_PUBLIC_KEYS`). Imprime uma chave por linha, em hex de 32 bytes minusculos, na ordem
lexicografica; se a constante em Rust mudar de proposito, rode de novo e atualize a constante, a
copia de `crates/arca-gateway/tests/token.rs` e este arquivo juntos. O CI nao roda este script.

Curva de Edwards retorcida do Ed25519: -x^2 + y^2 = 1 + d*x^2*y^2 sobre p = 2^255 - 19, com
d = -121665/121666; chave publica = y em little-endian com o bit de sinal de x no bit 255. O
ponto de ordem 8 e achado como L*P (L = ordem do subgrupo primo) para um P da curva e o subgrupo
gerado e enumerado (identidade, ordem 2, duas de ordem 4 e quatro de ordem 8).

Limites: so a matematica da curva e independente do codigo Rust; nao roda o `Verifier` nem o
aws-lc. A medicao de que uma chave de ordem pequena aceita token forjado (R = identidade, S = 0,
`cota` variada ate `k` multiplo da ordem) esta no PR #766, que executou zero (ordem 4), identidade
e ordem 2; para as outras cinco (a outra de ordem 4 e as quatro de ordem 8) a conclusao segue da
equacao e da ordem, nao de execucao (P-54, Sessao 229). O decoder do aws-lc-sys 0.47.0 rejeita
y >= p e x = 0 com sinal 1 (`aws-lc/crypto/fipsmodule/curve25519/curve25519_nohw.c:493-501` e
`:525-533`), entao so as oito encodings canonicas abaixo chegam a verificacao.
"""
import sys

P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, P - 2, P)) % P
IDENTITY = (0, 1)


def sqrt_mod(a):
    a %= P
    x = pow(a, (P + 3) // 8, P)
    if (x * x - a) % P == 0:
        return x
    x = (x * pow(2, (P - 1) // 4, P)) % P
    if (x * x - a) % P == 0:
        return x
    return None


def add(p1, p2):
    x1, y1 = p1
    x2, y2 = p2
    num = (x1 * y2 + y1 * x2) % P
    den = (1 + D * x1 * x2 * y1 * y2) % P
    x3 = num * pow(den, P - 2, P) % P
    num2 = (y1 * y2 + x1 * x2) % P
    den2 = (1 - D * x1 * x2 * y1 * y2) % P
    y3 = num2 * pow(den2, P - 2, P) % P
    return (x3, y3)


def mul(n, point):
    result = IDENTITY
    while n:
        if n & 1:
            result = add(result, point)
        point = add(point, point)
        n >>= 1
    return result


def encode(point):
    x, y = point
    out = bytearray(y.to_bytes(32, "little"))
    out[31] |= (x & 1) << 7
    return out.hex()


def point_for_y(y):
    yy = y * y % P
    num = (yy - 1) % P
    den = (D * yy + 1) % P
    x = sqrt_mod(num * pow(den, P - 2, P) % P)
    if x is None:
        return None
    return (x, y)


def small_order_points():
    found = {}
    y = 2
    while len(found) < 8:
        point = point_for_y(y)
        if point is not None:
            torsion = mul(L, point)
            if torsion != IDENTITY:
                current = IDENTITY
                for _ in range(8):
                    current = add(current, torsion)
                    found[encode(current)] = current
        y += 1
    if len(found) != 8:
        raise SystemExit(f"esperava 8 pontos de ordem pequena, achei {len(found)}")
    return found


def main():
    points = small_order_points()
    for key in sorted(points):
        point = points[key]
        if mul(8, point) != IDENTITY:
            raise SystemExit(f"{key} nao tem ordem dividindo 8")
        sys.stdout.write(key + "\n")


if __name__ == "__main__":
    main()
