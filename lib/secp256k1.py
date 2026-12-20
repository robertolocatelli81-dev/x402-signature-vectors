"""secp256k1: recupero della chiave pubblica da firma ECDSA, in Python puro (stdlib).

Serve a una cosa sola: verificare la firma dell'esempio nella spec x402 exact-EVM senza installare
un ecosistema. Nessuna dipendenza obbligatoria: la libreria gira sulla sola stdlib.
NON e' codice di produzione: niente protezioni side-channel, non firma nulla di reale.

Velocita' (1.7.0, 18/12/2026). Fino alla 1.6.2 ogni somma di punti era affine e pagava un inverso modulare con il
piccolo teorema di Fermat, pow(a, m - 2, m): l'83 % del tempo di verify.py. Ora:
  - l'inverso e' pow(a, -1, m) (Python >= 3.8), circa 9 volte piu' rapido; a = 0 mod m da' 0 come prima;
  - i punti viaggiano in coordinate di Jacobi (X, Y, Z) con x = X/Z^2, y = Y/Z^3: nessun inverso dentro il ciclo,
    uno solo alla fine;
  - il recupero calcola Q = u1*G + u2*R (u1 = -e/r, u2 = s/r mod N, lo stesso punto di r^-1 (sR - eG)) in un solo
    ciclo di raddoppi (trucco di Shamir/Straus) con le cifre wNAF degli scalari;
  - l'endomorfismo di secp256k1 (GLV) spezza ogni scalare in due di circa 128 bit: 128 raddoppi invece di 256;
  - i multipli dispari di G e di lambda*G (finestra 8, 64 punti affini ciascuno) si calcolano alla prima chiamata.
Le formule di somma e raddoppio non usano il coefficiente b della curva, come le affini di prima: anche su un punto
che non e' della curva _add e _mul danno lo stesso risultato della 1.6.2 (misurato nei test differenziali).

Backend nativo FACOLTATIVO: se `coincurve` (binding di libsecp256k1, MIT OR Apache-2.0) e' installato, il recupero
di una firma che ha gia' superato qui i controlli di range, recovery id e x < p (digest bytes di 32 byte, interi
esatti) passa da libsecp256k1. Ogni rifiuto resta di questo file, con lo stesso messaggio: quando libsecp256k1 non
recupera (punto non sulla curva, infinito) decide il Python puro. X402_SECP256K1_BACKEND=python (o ogni valore diverso
da vuoto e `coincurve`) lo esclude; `BACKEND` dice quale e' in uso.
"""
from __future__ import annotations

import os

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8

_W_G = 8            # finestra wNAF per G: 2^(8-2) = 64 multipli dispari precalcolati
_W_R = 5            # finestra wNAF per il punto della firma: 8 multipli dispari, calcolati a ogni recupero
_INF = (0, 1, 0)    # punto all'infinito in Jacobi: Z = 0


def _inv(a, m):
    # Stesso valore di pow(a, m - 2, m) per m primo, compreso a = 0 mod m (0), che pow(a, -1, m) rifiuterebbe.
    return pow(a, -1, m) if a % m else 0


def _add(p1, p2):
    """Somma affine (None = punto all'infinito), la stessa della 1.6.2 con l'inverso veloce."""
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if p1 == p2:
        lam = (3 * x1 * x1) * _inv(2 * y1, P) % P
    else:
        lam = (y2 - y1) * _inv(x2 - x1, P) % P
    x3 = (lam * lam - x1 - x2) % P
    return (x3, (lam * (x1 - x3) - y1) % P)


# ----------------------------------------------------------------------------- Jacobi (a = 0)
def _jdbl(p):
    """2P, formula dbl-2009-l (Explicit-Formulas Database, a = 0). Con Y = 0 (solo fuori dalla curva) Z3 = 2YZ = 0:
    l'infinito, come nella somma affine."""
    X, Y, Z = p
    if not Z:
        return _INF
    A = X * X % P
    B = Y * Y % P
    C = B * B % P
    D = 2 * ((X + B) * (X + B) - A - C) % P
    E = 3 * A
    X3 = (E * E - 2 * D) % P
    return (X3, (E * (D - X3) - 8 * C) % P, 2 * Y * Z % P)


def _jadd_aff(p, q):
    """P (Jacobi) + Q (affine, mai l'infinito), formula madd-2007-bl con i casi P = Q e P = -Q."""
    X1, Y1, Z1 = p
    x2, y2 = q
    if not Z1:
        return (x2 % P, y2 % P, 1)
    Z1Z1 = Z1 * Z1 % P
    H = (x2 * Z1Z1 - X1) % P
    S = (y2 * Z1 * Z1Z1 - Y1) % P
    if not H:
        return _jdbl(p) if not S else _INF
    HH = H * H % P
    I4 = 4 * HH
    J = H * I4
    r = 2 * S
    V = X1 * I4
    X3 = (r * r - J - 2 * V) % P
    return (X3, (r * (V - X3) - 2 * Y1 * J) % P, 2 * Z1 * H % P)


def _to_affine(p):
    X, Y, Z = p
    if not Z % P:
        return None
    zi = pow(Z, -1, P)
    zi2 = zi * zi % P
    return (X * zi2 % P, Y * zi2 * zi % P)


def _batch_affine(punti):
    """Molti punti di Jacobi (nessuno all'infinito) in affine con UN solo inverso (trucco di Montgomery)."""
    prefissi, acc = [], 1
    for _, _, Z in punti:
        prefissi.append(acc)
        acc = acc * Z % P
    inv = pow(acc, -1, P)
    out = [None] * len(punti)
    for i in range(len(punti) - 1, -1, -1):
        X, Y, Z = punti[i]
        zi = inv * prefissi[i] % P
        inv = inv * Z % P
        zi2 = zi * zi % P
        out[i] = (X * zi2 % P, Y * zi2 * zi % P)
    return out


def _odd_multiples(pt, w):
    """[1P, 3P, …, (2^(w-1) - 1)P] in affine. None se un multiplo cade all'infinito (punto di ordine piccolo: solo
    fuori dalla curva), e allora il chiamante ripiega sul metodo affine della 1.6.2."""
    doppio = _jdbl((pt[0], pt[1], 1))
    if not doppio[2]:
        return None
    d_aff = _to_affine(doppio)
    acc = [(pt[0] % P, pt[1] % P, 1)]
    for _ in range((1 << (w - 2)) - 1):
        nxt = _jadd_aff(acc[-1], d_aff)
        if not nxt[2]:
            return None
        acc.append(nxt)
    return _batch_affine(acc)


def _wnaf(k, w):
    """Cifre wNAF di k >= 0, dalla meno significativa: ogni cifra e' 0 o dispari in (-2^(w-1), 2^(w-1))."""
    cifre, mod, meta = [], 1 << w, 1 << (w - 1)
    while k:
        if k & 1:
            d = k & (mod - 1)
            if d >= meta:
                d -= mod
            k -= d
        else:
            d = 0
        cifre.append(d)
        k >>= 1
    return cifre


# Endomorfismo di secp256k1 (Gallant-Lambert-Vanstone): lambda*(x, y) = (beta*x, y) per ogni punto della curva, con
# lambda^3 = 1 mod N e beta^3 = 1 mod P. Uno scalare k diventa k1 + k2*lambda con |k1|, |k2| < 2^129: meta' dei
# raddoppi. (a1, b1), (a2, b2) e' la base ridotta del reticolo {(x, y): x + y*lambda = 0 mod N}, la stessa di
# libsecp256k1; i test differenziali ricontrollano lambda*G = (beta*GX, GY) e la scomposizione.
# Solo su punti della curva: G e il punto R della firma, gia' verificato. _mul su un punto qualsiasi non la usa.
_LAMBDA = 0x5363AD4CC05C30E0A5261C028812645A122E22EA20816678DF02967C1B23BD72
_BETA = 0x7AE96A2B657C07106E64479EAC3434E99CF0497512F58995C1396C28719501EE
_A1 = 0x3086D221A7D46BCDE86C90E49284EB15
_B1 = -0xE4437ED6010E88286F547FA90ABFE4C3
_A2 = 0x114CA50F7A8E2F3F657C1108D9D44CFD8
_B2 = _A1


def _glv(k):
    """k = k1 + k2*lambda (mod N), k1 e k2 interi con segno di circa 128 bit."""
    c1 = (_B2 * k + N // 2) // N
    c2 = (-_B1 * k + N // 2) // N
    return k - c1 * _A1 - c2 * _A2, -c1 * _B1 - c2 * _B2


def _endo(tab):
    """Le tabelle di lambda*P da quelle di P: (beta*x, y), nessuna somma di punti."""
    pos, neg = tab
    return ([(_BETA * x % P, y) for x, y in pos], [(_BETA * x % P, y) for x, y in neg])


def _termini_glv(k, tab, tab_lambda, w):
    """k*P (P della curva) come k1*P + k2*(lambda P); uno scalare negativo scambia le tabelle dei multipli."""
    out = []
    for kk, t in zip(_glv(k % N), (tab, tab_lambda)):
        if kk < 0:
            kk, t = -kk, (t[1], t[0])
        out.append((kk, t, w))
    return out


_G_TAB = None


def _g_tables():
    """Multipli dispari di G e di lambda*G, calcolati alla prima chiamata."""
    global _G_TAB
    if _G_TAB is None:
        pos = _odd_multiples((GX, GY), _W_G)
        tab = (pos, [(x, P - y) for x, y in pos])
        _G_TAB = (tab, _endo(tab))
    return _G_TAB


def _lincomb(termini):
    """Somma di k_i * P_i in un solo ciclo di raddoppi. termini: [(k >= 0, (pos, neg) tabelle dei multipli dispari,
    finestra)]. Restituisce il punto in Jacobi."""
    piani = [(_wnaf(k, w), pos, neg) for k, (pos, neg), w in termini]
    lung = max((len(c) for c, _, _ in piani), default=0)
    acc = _INF
    for i in range(lung - 1, -1, -1):
        acc = _jdbl(acc)
        for cifre, pos, neg in piani:
            if i < len(cifre):
                d = cifre[i]
                if d > 0:
                    acc = _jadd_aff(acc, pos[d >> 1])
                elif d < 0:
                    acc = _jadd_aff(acc, neg[(-d) >> 1])
    return acc


def _tabella(pt, w):
    pos = _odd_multiples(pt, w)
    if pos is None:
        return None
    return (pos, [(x, (P - y) % P) for x, y in pos])


def _mul(k, p):
    """k*p in affine (None = infinito), k intero >= 0. Stesso risultato della 1.6.2, anche per punti fuori dalla
    curva: le formule non usano b, e un punto di ordine piccolo (solo fuori dalla curva) torna al metodo affine."""
    if not isinstance(k, int) or k < 0:
        raise ValueError("_mul: lo scalare deve essere un intero >= 0")
    if k == 0:
        return None
    if p is None:
        return None
    if p == (GX, GY):
        return _to_affine(_lincomb(_termini_glv(k, *_g_tables(), _W_G)))
    tab = _tabella(p, _W_R)
    if tab is None:
        return _mul_affine(k, p)
    return _to_affine(_lincomb([(k, tab, _W_R)]))


def _mul_affine(k, p):
    """Il double-and-add affine della 1.6.2, per i soli punti di ordine piccolo fuori dalla curva."""
    r = None
    while k:
        if k & 1:
            r = _add(r, p)
        p = _add(p, p)
        k >>= 1
    return r


# ----------------------------------------------------------------------------- backend nativo facoltativo
def _carica_nativo():
    if os.environ.get("X402_SECP256K1_BACKEND", "") not in ("", "coincurve"):
        return None
    try:
        from coincurve import PublicKey   # noqa: PLC0415 - facoltativo
    except Exception:                     # noqa: BLE001  classe-ok: C9 assente o rotto = si usa il Python puro
        return None
    return PublicKey


_NATIVO = _carica_nativo()
BACKEND = "coincurve" if _NATIVO is not None else "python"


def _recupero_nativo(msg_hash, r, s, rec_id):
    try:
        pk = _NATIVO.from_signature_and_message(r.to_bytes(32, "big") + s.to_bytes(32, "big") + bytes([rec_id]),
                                                msg_hash, hasher=None)
    except Exception:                     # noqa: BLE001  classe-ok: C9 None = decide il Python puro, col suo motivo
        return None
    raw = pk.format(compressed=False)
    return (int.from_bytes(raw[1:33], "big"), int.from_bytes(raw[33:65], "big"))


def recover_public_key(msg_hash: bytes, r: int, s: int, rec_id: int):
    """Q = r^-1 (sR - eG). rec_id ∈ {0,1} (dal parametro v della firma Ethereum: v-27)."""
    if not (1 <= r < N and 1 <= s < N):
        raise ValueError("r/s fuori range")
    if rec_id not in (0, 1, 2, 3):
        # Bug trovato dalla cross-validazione contro libsecp256k1 (11/09/2026): con v=0 il chiamante
        # calcola rec_id = 0-27 = -27, e senza questo controllo lo shift `-27 >> 1` produceva un punto
        # qualsiasi e un indirizzo INVENTATO, mentre libsecp256k1 rifiuta. Un recupero che non rifiuta
        # un recovery id impossibile fabbrica firmatari.
        raise ValueError(f"recovery id {rec_id} fuori da {{0,1,2,3}}")
    x = r + N * (rec_id >> 1)
    if x >= P:
        raise ValueError("x fuori campo")
    if (_NATIVO is not None and type(msg_hash) is bytes and len(msg_hash) == 32
            and type(r) is int and type(s) is int and type(rec_id) is int):
        # libsecp256k1 riceve r, s in [1, N-1], rec_id in {0..3} e x < p. Se recupera una chiave, x era sulla curva
        # e il punto non e' l'infinito; se fallisce, il motivo (punto non sulla curva o infinito) lo decide il
        # Python puro qui sotto, con il suo messaggio.
        Q = _recupero_nativo(msg_hash, r, s, rec_id)
        if Q is not None:
            return Q
    alpha = (pow(x, 3, P) + 7) % P
    beta = pow(alpha, (P + 1) // 4, P)          # p ≡ 3 (mod 4): radice quadrata diretta
    if pow(beta, 2, P) != alpha:
        raise ValueError("punto non sulla curva")
    y = beta if (beta % 2) == (rec_id & 1) else P - beta
    R = (x, y)
    e = int.from_bytes(msg_hash, "big") % N
    r_inv = _inv(r, N)
    tab_r = _tabella(R, _W_R)
    Q = _to_affine(_lincomb(_termini_glv((N - e) * r_inv % N, *_g_tables(), _W_G)
                            + _termini_glv(s * r_inv % N, tab_r, _endo(tab_r), _W_R)))
    if Q is None:
        # Punto all'infinito: succede quando sR == eG (costruibile a tavolino: R = kG, s = e/k).
        # Non e' una chiave pubblica. libsecp256k1 fallisce il recupero; un'implementazione che
        # lo serializza (address(0) alla ecrecover, o keccak di 64 byte zero) fabbrica un firmatario.
        raise ValueError("recupero al punto all'infinito: nessuna chiave pubblica")
    return Q


def public_key_to_address(pub, keccak) -> str:
    x, y = pub
    return "0x" + keccak(x.to_bytes(32, "big") + y.to_bytes(32, "big")).hex()[-40:]


def sign(msg_hash: bytes, priv: int, k: int):
    """Firma ECDSA — usata SOLO per il controllo positivo (k fornito, non e' produzione)."""
    R = _mul(k, (GX, GY))
    r = R[0] % N
    e = int.from_bytes(msg_hash, "big") % N
    s = (_inv(k, N) * (e + r * priv)) % N
    rec = (R[1] & 1) ^ (1 if s > N // 2 else 0)
    if s > N // 2:
        s = N - s
    return r, s, rec


def self_test(keccak):
    """Controllo positivo NON circolare: firmo con una chiave nota, recupero, confronto l'indirizzo."""
    priv = 0x4646464646464646464646464646464646464646464646464646464646464646
    pub_atteso = _mul_affine(priv, (GX, GY))      # il metodo affine indipendente, non il ciclo di Jacobi
    addr_atteso = public_key_to_address(pub_atteso, keccak)
    h = keccak(b"controllo positivo x402")
    r, s, rec = sign(h, priv, k=0x1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF)
    pub_rec = recover_public_key(h, r, s, rec)
    return {"indirizzo_atteso": addr_atteso,
            "indirizzo_recuperato": public_key_to_address(pub_rec, keccak),
            "ok": pub_rec == pub_atteso}
