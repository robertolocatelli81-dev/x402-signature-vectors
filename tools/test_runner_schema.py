#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Controllo del runner chiuso (10-11/10/2026): su una copia temporanea della suite, un vettore con un campo che lo schema
non prevede — al primo livello, in `eip712`, in `expected` — rende `verify.py` rosso (exit 1) e la riga NOMINA il campo;
la copia non toccata resta verde (exit 0: controllo che deve passare). La copia viene rimossa alla fine."""
import json, os, shutil, subprocess, sys, tempfile

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KEY = "x_unknown_2026"


def run(d):
    p = subprocess.run([sys.executable, os.path.join(d, "verify.py")], cwd=d, capture_output=True, text=True, timeout=600, encoding="utf-8",
                       env={**os.environ, "PYTHONIOENCODING": "utf-8"})
    return p.returncode, p.stdout


def main():
    tmp = tempfile.mkdtemp(prefix="x402-runner-schema-")
    try:
        d = os.path.join(tmp, "s")
        shutil.copytree(BASE, d, ignore=shutil.ignore_patterns(".git", "__pycache__"))
        rc, out = run(d)
        assert rc == 0, "suite non toccata: il runner deve essere verde\n" + out[-800:]
        vdir = os.path.join(d, "vectors"); first = sorted(f for f in os.listdir(vdir) if f.endswith(".json"))[0]
        orig = open(os.path.join(vdir, first), encoding="utf-8").read()
        for where in ("", "eip712", "expected"):
            v = json.loads(orig)
            (v if not where else v[where])[KEY] = 1
            with open(os.path.join(vdir, first), "w", encoding="utf-8", newline="\n") as f:
                json.dump(v, f, ensure_ascii=False, indent=1)
            rc, out = run(d)
            row = [l for l in out.splitlines() if "FALLITO" in l]
            assert rc == 1 and len(row) == 1 and KEY in row[0], (where or "top", rc, row)
            with open(os.path.join(vdir, first), "w", encoding="utf-8", newline="\n") as f:
                f.write(orig)
        # 13/11/2026: three more ways a vector file could pass the runner with a second reading. Each must be FALLITO.
        altri = []
        v = json.loads(orig); t0 = v["eip712"]["primaryType"]; v["eip712"]["types"][t0][0][KEY] = 1
        altri.append(("membro di una definizione di tipo", json.dumps(v, ensure_ascii=False, indent=1), KEY))
        v = json.loads(orig); v["signature"] += "\n"
        altri.append(("firma con a capo finale", json.dumps(v, ensure_ascii=False, indent=1), "pattern"))
        doppio = orig.rstrip()[:-1].rstrip() + ',\n "expected": ' + json.dumps(json.loads(orig)["expected"]) + "\n}\n"
        altri.append(("membro ripetuto fuori da /eip712", doppio, "membro ripetuto"))
        # 21/11/2026: un file che il lettore di SPEC.md §3.1 non legge e' FALLITO col motivo, mai un'eccezione del runner
        # (prima: JSONDecodeError per un testo tronco; per un intero di 5000 cifre, eccezione o no secondo
        # PYTHONINTMAXSTRDIGITS). Il runner gira in un figlio con l'ambiente di questo processo.
        altri.append(("testo tronco", orig[:len(orig) // 2], "non leggibile"))
        altri.append(("intero di 5000 cifre in un membro in piu'", orig.rstrip()[:-1].rstrip() + ',\n "x": ' + "9" * 5000 + "\n}\n",
                      "non leggibile"))
        altri.append(("1e400 in un membro in piu'", orig.rstrip()[:-1].rstrip() + ',\n "x": 1e400\n}\n', "non leggibile"))
        altri.append(("annidato 65 livelli", orig.rstrip()[:-1].rstrip() + ',\n "x": ' + "[" * 65 + "]" * 65 + "\n}\n",
                      "non leggibile"))
        for nome, testo, segno in altri:
            with open(os.path.join(vdir, first), "w", encoding="utf-8", newline="\n") as f:
                f.write(testo)
            rc, out = run(d)
            row = [l for l in out.splitlines() if "FALLITO" in l]
            assert rc == 1 and len(row) == 1 and segno in row[0], (nome, rc, row)
            with open(os.path.join(vdir, first), "w", encoding="utf-8", newline="\n") as f:
                f.write(orig)
        print("runner chiuso: 3/3 campi non previsti -> FALLITO con il campo nominato; "
              f"{len(altri)}/{len(altri)} seconde letture o testi non leggibili (membro di tipo, a capo finale, membro "
              "ripetuto, testo tronco, intero di 5000 cifre, 1e400, 65 livelli) -> FALLITO; "
              "suite intatta verde")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
