#!/usr/bin/env python3
"""Gate di integrita' FAIL-CLOSED sul manifest: ogni file dichiarato deve combaciare byte per byte.

Senza questo, una suite di vettori e' solo una cartella di file: nulla impedisce che un vettore
cambi silenziosamente e che i verdetti di ieri non siano piu' quelli di oggi.
"""
import hashlib
import json
import os
import sys

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def sha256(percorso):
    with open(percorso, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def genera():
    voci = {}
    for radice, _, file in os.walk(BASE):
        # Il percorso DENTRO la suite, con "/" su ogni sistema (Windows da' "\\"). Relativo a BASE: con il percorso
        # assoluto una suite posata sotto ".../node_modules/..." (o .git, .xval, __pycache__) escludeva ogni file e il
        # cancello passava con qualunque file piantato (15/12/2026).
        radice_n = "/" + os.path.relpath(radice, BASE).replace(os.sep, "/")
        # Esclusi: .git, cache e il venv locale di cross-validazione (.xval); .github resta dentro.
        # node_modules: l'ambiente dell'adattatore TypeScript (`npm ci --prefix tools/adapters/typescript`), non la suite.
        if any(p in radice_n + "/" for p in ("/.git/", "/__pycache__/", "/.xval/", "/node_modules/")):
            continue
        for f in sorted(file):
            # `.git` come FILE: in una worktree o in un submodule e' un puntatore ("gitdir: …"), non un file della suite
            # (13/11/2026: in una worktree la verifica dava "NON DICHIARATO .git" e --genera lo registrava).
            if f in ("manifest.json", ".git") or f.endswith((".pyc", ".log")):
                continue
            rel = os.path.relpath(os.path.join(radice, f), BASE).replace(os.sep, "/")
            voci[rel] = sha256(os.path.join(radice, f))
    vettori = sorted(v for v in voci if v.startswith("vectors/"))
    return {"suite": "x402-signature-vectors", "version": "1.7.0",
            "counts": {"files": len(voci), "vectors": len(vettori)},
            "files": dict(sorted(voci.items()))}


def verifica():
    p = os.path.join(BASE, "manifest.json")
    if not os.path.exists(p):
        print("manifest assente: FAIL-CLOSED"); return 2
    m = json.load(open(p, encoding="utf-8"))
    atteso, problemi = m["files"], []
    for rel, h in atteso.items():
        f = os.path.join(BASE, rel)
        if not os.path.exists(f):
            problemi.append(f"MANCANTE  {rel}")
        elif sha256(f) != h:
            problemi.append(f"ALTERATO  {rel}")
    presenti = set(genera()["files"])
    for extra in sorted(presenti - set(atteso)):
        problemi.append(f"NON DICHIARATO  {extra}")
    n_vec = len([v for v in atteso if v.startswith("vectors/")])
    if n_vec != m["counts"]["vectors"]:
        problemi.append(f"conteggio vettori incoerente: {n_vec} != {m['counts']['vectors']}")
    if problemi:
        print("INTEGRITA' VIOLATA:"); [print("  " + x) for x in problemi]; return 1
    print(f"manifest integro: {m['counts']['files']} file, {m['counts']['vectors']} vettori, "
          f"tutti gli sha256 combaciano")
    return 0


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--genera":
        with open(os.path.join(BASE, "manifest.json"), "w", encoding="utf-8", newline="\n") as fh:
            json.dump(genera(), fh, indent=2)
            fh.write("\n")                          # file di testo POSIX: termina con newline
        print("manifest generato")
        sys.exit(0)
    sys.exit(verifica())
