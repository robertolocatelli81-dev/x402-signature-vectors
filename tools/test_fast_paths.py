#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The fast paths of lib/ (1.7.0) against the code they replace, and the native paths against the pure Python.

Oracle: tools/oracle_v162/, byte for byte lib/secp256k1.py and lib/eip712.py of tag v1.6.2 (the sha256 are checked
here first). Every comparison is on the OUTCOME: the value returned, or the exception class and its message.

  1. keccak256: every length 0..1100 (every block border), plus non-bytes inputs (bytearray, memoryview, list of
     ints, int, str, None), old against new pure Python, and against each native Keccak present (OpenSSL's
     KECCAK-256 through hashlib, pycryptodome), alone and as chosen by default.
  2. recover_public_key: random and edge-case signatures (r, s in {0, 1, N/2, N/2+1, N-1, N, N+1, P-N, 2^256-1, -1};
     recovery ids -27..28 and bools; digests of 0, 31, 32, 33 bytes, bytearray, list, str; x >= p; points not on the
     curve; signatures built to recover to the point at infinity; R = +-G with u1 = u2, where the joint sum adds a
     point to itself or to its opposite), old against new.
  3. _inv, _mul, _add and sign, old against new, on G, on random curve points and on random points NOT on the curve;
     the GLV constants: lambda^3 = 1 mod N, beta^3 = 1 mod P, lambda*G = (beta*GX, GY), a + b*lambda = 0 mod N for
     both basis vectors, and k = k1 + k2*lambda with |k1|, |k2| < 2^129 on 5004 scalars.
  4. verify.py on the 85 vectors with lib/ and with the oracle in its place: the same output, byte for byte.
  5. With coincurve installed: the native recovery against the pure Python on --nativi cases (default 20 000), all
     the kinds of point 2, the same outcome every time.

  python3 tools/test_fast_paths.py [--casi N] [--nativi N] [--seed S] [--solo-nativi]
Exit 0 = no difference; 1 = a difference (printed); 2 = the oracle is not the v1.6.2 code.
"""
import argparse
import hashlib
import importlib.util
import os
import random
import shutil
import subprocess
import sys
import tempfile
import unittest.mock

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ORACLE = os.path.join(BASE, "tools", "oracle_v162")
ORACLE_SHA256 = {"eip712.py": "637b50e9ff634d2e80943d3c38fe02abd1883d9e6071d198db4fe65cbc35feff",
                 "secp256k1.py": "7e10ceb85840d1049dc2fbdef4c03e14a5af9a29c78eba54d4393695402a1f69"}


def carica(nome, percorso, ambiente):
    """Load a module from a file with the given backend variables set during its import (they are read there)."""
    with unittest.mock.patch.dict(os.environ, ambiente):      # restored on exit, also when the import fails
        spec = importlib.util.spec_from_file_location(nome, percorso)
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        return m


def esito(f, *a):
    try:
        return ("ok", f(*a))
    except Exception as ex:                                   # noqa: BLE001 - the outcome IS the exception
        return (type(ex).__name__, str(ex))


PURO = {"X402_SECP256K1_BACKEND": "python", "X402_KECCAK_BACKEND": "python"}


def casi_recupero(rnd, S, n):
    """n inputs for recover_public_key, every kind in turn. S (the new module) only builds inputs."""
    N, P = S.N, S.P
    bordi = [0, 1, 2, N // 2, N // 2 + 1, N - 1, N, N + 1, P - N - 1, P - N, P - N + 1, 2 ** 256 - 1, -1]
    rec_ids = [-27, -1, 0, 1, 2, 3, 4, 27, 28, True, False]
    digest = [b"", bytes(31), bytes(32), bytes(33), b"\xff" * 32, N.to_bytes(32, "big"), (N + 5).to_bytes(32, "big"),
              bytearray(rnd.getrandbits(256).to_bytes(32, "big")), list(range(32)), "0" * 64]
    out = []
    i = 0
    while len(out) < n:
        tipo = i % 8
        i += 1
        h = rnd.getrandbits(256).to_bytes(32, "big")
        if tipo == 0:                                           # random r, s, recovery id: valid or not on the curve
            out.append((h, rnd.randrange(1, N), rnd.randrange(1, N), rnd.randrange(4)))
        elif tipo == 1:                                         # a real signature, low-s or its high-s twin
            priv, k = rnd.randrange(1, N), rnd.randrange(1, N)
            r, s, rec = S.sign(h, priv, k)
            out.append((h, r, s, rec) if rnd.random() < 0.7 else (h, r, N - s, rec ^ 1))
        elif tipo == 2:                                         # edge values of r and s
            out.append((h, rnd.choice(bordi), rnd.choice(bordi), rnd.randrange(4)))
        elif tipo == 3:                                         # recovery ids outside {0..3}, bools
            out.append((h, rnd.randrange(1, N), rnd.randrange(1, N), rnd.choice(rec_ids)))
        elif tipo == 4:                                         # digests of other lengths and types
            out.append((rnd.choice(digest), rnd.randrange(1, N), rnd.randrange(1, N), rnd.randrange(2)))
        elif tipo == 5:                                         # recovery id 2/3: x = r + N, below or above p
            r = rnd.choice([rnd.randrange(1, P - N), rnd.randrange(P - N, N), P - N - 1, P - N])
            out.append((h, r, rnd.randrange(1, N), rnd.choice([2, 3])))
        elif tipo == 7:                                         # R = +-G and u1 = u2 = t: the joint sum meets G
            t = rnd.choice([1, 2, 3, rnd.randrange(1, 2 ** 20), rnd.randrange(1, N)])   # twice (doubling inside the
            r = S.GX                                                                   # addition), or -G (infinity)
            out.append(((-r * t % N).to_bytes(32, "big"), r, r * t % N, (S.GY & 1) ^ rnd.randrange(2)))
        else:                                                   # sR == eG: the point at infinity
            k = rnd.randrange(1, N)
            Rx, Ry = S._mul(k, (S.GX, S.GY))
            e = int.from_bytes(h, "big") % N
            if Rx < N and e:
                out.append((h, Rx, e * pow(k, -1, N) % N, Ry & 1))
    return out


def punti(rnd, S, n):
    """G, random points of the curve, random points NOT on the curve, and None."""
    out = [(S.GX, S.GY), None]
    while len(out) < n:
        x = rnd.randrange(S.P)
        if rnd.random() < 0.5:
            out.append((x, rnd.randrange(S.P)))                 # almost surely not on the curve
            continue
        a = (pow(x, 3, S.P) + 7) % S.P
        y = pow(a, (S.P + 1) // 4, S.P)
        if y * y % S.P == a:
            out.append((x, y))
    return out


def confronta(nome, f_vecchia, f_nuova, ingressi, differenze):
    for a in ingressi:
        v, w = esito(f_vecchia, *a), esito(f_nuova, *a)
        if v != w:
            differenze.append((nome, repr(a)[:160], repr(v)[:160], repr(w)[:160]))
    return len(ingressi)


def verify_identico():
    """verify.py with lib/ and with the oracle as lib/: the same stdout and exit code."""
    tmp = tempfile.mkdtemp(prefix="x402-fast-")
    try:
        uscite = []
        for sorgente in (os.path.join(BASE, "lib"), ORACLE):
            d = os.path.join(tmp, "s%d" % len(uscite))
            shutil.copytree(BASE, d, ignore=shutil.ignore_patterns(".git", "__pycache__", ".xval", "node_modules"))
            for f in ORACLE_SHA256:
                shutil.copyfile(os.path.join(sorgente, f), os.path.join(d, "lib", f))
            p = subprocess.run([sys.executable, "verify.py"], cwd=d, capture_output=True, timeout=1800,
                               env={**os.environ, "PYTHONIOENCODING": "utf-8"})
            uscite.append((p.returncode, p.stdout))
        return uscite[0] == uscite[1], uscite[0][1].decode("utf-8", "replace").strip().splitlines()[-1:]
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--casi", type=int, default=210, help="recoveries compared with the v1.6.2 oracle")
    ap.add_argument("--nativi", type=int, default=20000, help="recoveries compared native vs pure (with coincurve)")
    ap.add_argument("--seed", type=int, default=1218)
    ap.add_argument("--solo-nativi", action="store_true", help="only point 5")
    a = ap.parse_args()
    for f, want in ORACLE_SHA256.items():
        with open(os.path.join(ORACLE, f), "rb") as fh:
            if hashlib.sha256(fh.read()).hexdigest() != want:
                print("oracle", f, "is not the v1.6.2 code")
                return 2
    lib = os.path.join(BASE, "lib")
    vecchia_S = carica("s162", os.path.join(ORACLE, "secp256k1.py"), {})
    vecchia_E = carica("e162", os.path.join(ORACLE, "eip712.py"), {})
    nuova_S = carica("s170", os.path.join(lib, "secp256k1.py"), PURO)
    nuova_E = carica("e170", os.path.join(lib, "eip712.py"), PURO)
    auto_S = carica("s170auto", os.path.join(lib, "secp256k1.py"), {"X402_SECP256K1_BACKEND": ""})
    assert nuova_S.BACKEND == "python" and nuova_E.KECCAK_BACKEND == "python"
    rnd = random.Random(a.seed)
    diff, conti = [], {}

    if not a.solo_nativi:
        k_in = [(bytes(rnd.getrandbits(8) for _ in range(n)),) for n in range(1101)]
        k_in += [(bytearray(b"abc"),), (memoryview(b"abc"),), ([1, 2, 3],), (5,), ("abc",), (None,), (b"\x00" * 136,)]
        conti["keccak pure"] = confronta("keccak pure", vecchia_E.keccak256, nuova_E.keccak256, k_in, diff)
        for scelta in ("openssl", "pycryptodome", ""):          # each native Keccak alone, then the default choice
            m = carica("e170" + scelta, os.path.join(lib, "eip712.py"), {"X402_KECCAK_BACKEND": scelta})
            if scelta and m.KECCAK_BACKEND != scelta:
                conti["keccak %s (absent: not run)" % scelta] = 0
                continue
            conti["keccak %s%s" % (m.KECCAK_BACKEND, " (default)" if not scelta else "")] = confronta(
                "keccak " + m.KECCAK_BACKEND, vecchia_E.keccak256, m.keccak256, k_in, diff)
        casi = casi_recupero(rnd, nuova_S, a.casi)
        conti["recover"] = confronta("recover", vecchia_S.recover_public_key, nuova_S.recover_public_key, casi, diff)
        pt = punti(rnd, nuova_S, 24)
        scalari = [0, 1, 2, 3, nuova_S.N - 1, nuova_S.N, nuova_S.N + 1, 2 ** 256 - 1] + [rnd.getrandbits(260)
                                                                                          for _ in range(8)]
        mul_in = [(k, p) for p in pt for k in rnd.sample(scalari, 3)]
        conti["_mul"] = confronta("_mul", vecchia_S._mul, nuova_S._mul, mul_in, diff)
        add_in = [(p, q) for p in pt for q in rnd.sample(pt, 4)] + [(p, p) for p in pt]
        add_in += [(p, (p[0], (-p[1]) % nuova_S.P)) for p in pt if p]
        add_in += [((x, 0), (x, 0)) for x in (0, 1, rnd.randrange(nuova_S.P))]          # 2y = 0: _inv(0)
        inv_in = [(a, m) for m in (nuova_S.P, nuova_S.N)
                  for a in (0, m, 2 * m, -m, 1, -1, m - 1, m + 1, rnd.randrange(m), -rnd.randrange(m))]
        conti["_inv"] = confronta("_inv", vecchia_S._inv, nuova_S._inv, inv_in, diff)
        G = (nuova_S.GX, nuova_S.GY)                            # GLV: lambda*G and the split k = k1 + k2*lambda
        if vecchia_S._mul(nuova_S._LAMBDA, G) != (nuova_S._BETA * nuova_S.GX % nuova_S.P, nuova_S.GY):
            diff.append(("glv", "lambda*G", "(beta*GX, GY)", "different"))
        L, B, NN, PP = nuova_S._LAMBDA, nuova_S._BETA, nuova_S.N, nuova_S.P
        A1, B1, A2, B2 = nuova_S._A1, nuova_S._B1, nuova_S._A2, nuova_S._B2
        prop = (pow(L, 3, NN), pow(B, 3, PP), (A1 + B1 * L) % NN, (A2 + B2 * L) % NN)
        if prop != (1, 1, 0, 0):
            diff.append(("glv", "lambda^3, beta^3, a + b*lambda", "1, 1, 0, 0", "different"))
        for k in [0, 1, nuova_S.N - 1, nuova_S._LAMBDA] + [rnd.randrange(nuova_S.N) for _ in range(5000)]:
            k1, k2 = nuova_S._glv(k)
            if (k1 + k2 * nuova_S._LAMBDA - k) % nuova_S.N or max(abs(k1), abs(k2)) >= 2 ** 129:
                diff.append(("glv", k, k1, k2))
        conti["glv split"] = 5004
        conti["_add"] = confronta("_add", vecchia_S._add, nuova_S._add, add_in, diff)
        sign_in = [(rnd.getrandbits(256).to_bytes(32, "big"), rnd.randrange(1, nuova_S.N), rnd.randrange(1, nuova_S.N))
                   for _ in range(24)]
        conti["sign"] = confronta("sign", vecchia_S.sign, nuova_S.sign, sign_in, diff)
        conti["self_test"] = confronta("self_test", vecchia_S.self_test, nuova_S.self_test,
                                       [(vecchia_E.keccak256,)], diff)
        uguale, coda = verify_identico()
        conti["verify.py (85 vectors) " + " ".join(coda)] = 1
        if not uguale:
            diff.append(("verify.py", "-", "output with the v1.6.2 lib", "different"))

    if auto_S.BACKEND == "coincurve" and a.nativi:
        casi = casi_recupero(rnd, nuova_S, a.nativi)
        conti["recover coincurve vs pure"] = confronta("recover native", nuova_S.recover_public_key,
                                                       auto_S.recover_public_key, casi, diff)
    else:
        conti["recover coincurve vs pure (coincurve absent: not run)"] = 0

    for k, v in conti.items():
        print("%-60s %6d cases" % (k, v))
    for d in diff[:20]:
        print("DIFFERENCE", *d)
    print("differences:", len(diff))
    return 1 if diff else 0


if __name__ == "__main__":
    sys.exit(main())
