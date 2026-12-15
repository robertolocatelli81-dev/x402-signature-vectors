#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""check_manifest.py inside a git worktree or a submodule, where `.git` is a FILE ("gitdir: …"), not a directory.

On a temporary copy of the suite with a `.git` file: the verification must pass, `--genera` must not record `.git`,
and a planted undeclared file must still be caught (the exclusion must not open a hole). Measured on 13/11/2026
before the fix: the verification failed with "NON DICHIARATO .git" and `--genera` wrote `.git` into manifest.json.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def run(d, *args):
    p = subprocess.run([sys.executable, os.path.join(d, "tools", "check_manifest.py"), *args], cwd=d,
                       capture_output=True, text=True, timeout=300, encoding="utf-8",
                       env={**os.environ, "PYTHONIOENCODING": "utf-8"})
    return p.returncode, p.stdout


def main():
    tmp = tempfile.mkdtemp(prefix="x402-manifest-wt-")
    try:
        d = os.path.join(tmp, "s")
        shutil.copytree(BASE, d, ignore=shutil.ignore_patterns(".git", "__pycache__", ".xval"))
        with open(os.path.join(d, ".git"), "w", encoding="utf-8", newline="\n") as f:
            f.write("gitdir: /nonexistent/.git/worktrees/s\n")
        rc, out = run(d)
        assert rc == 0, f"worktree: la verifica deve passare con un FILE .git\n{out}"
        rc, out = run(d, "--genera")
        assert rc == 0, out
        files = json.load(open(os.path.join(d, "manifest.json"), encoding="utf-8"))["files"]
        assert ".git" not in files, "--genera ha registrato il file .git"
        with open(os.path.join(d, "vectors", "zzz-planted.txt"), "w", encoding="utf-8", newline="\n") as f:
            f.write("x\n")
        rc, out = run(d)
        assert rc == 1 and "NON DICHIARATO  vectors/zzz-planted.txt" in out, f"file piantato non visto\n{out}"
        os.remove(os.path.join(d, "vectors", "zzz-planted.txt"))
        # Le cartelle escluse (ambiente npm, venv di cross-validazione, cache) non sono file della suite...
        esclusi = ("tools/adapters/typescript/node_modules/ws/index.js", ".xval/lib/x.py", "tools/__pycache__/x.txt",
                   "audit/.git/HEAD")
        # ...ma solo con quel nome esatto: un nome che comincia allo stesso modo e' un file come gli altri.
        visti = ("node_modules_x/a.js", ".xvalue/b.py", "tools/adapters/typescript/node_modulesx/c.js",
                 "lib/__pycache__x/d.py")
        for rel in esclusi + visti:
            os.makedirs(os.path.dirname(os.path.join(d, rel)), exist_ok=True)
            with open(os.path.join(d, rel), "w", encoding="utf-8", newline="\n") as f:
                f.write("x\n")
        rc, out = run(d)
        assert rc == 1, out
        for rel in visti:
            assert f"NON DICHIARATO  {rel}" in out, f"{rel}: file piantato non visto\n{out}"
        for rel in esclusi:
            assert rel not in out, f"{rel}: cartella esclusa contata\n{out}"
        for rel in visti:
            os.remove(os.path.join(d, rel))
        rc, out = run(d)
        assert rc == 0, f"cartelle escluse: la verifica deve passare\n{out}"
        # Le esclusioni guardano il percorso DENTRO la suite: posata sotto ".../node_modules/..." vede ancora un file piantato.
        d2 = os.path.join(tmp, "node_modules", "__pycache__", ".xval", "s")
        shutil.copytree(d, d2)
        rc, out = run(d2)
        assert rc == 0, f"suite sotto node_modules: la verifica deve passare\n{out}"
        with open(os.path.join(d2, "lib", "zzz-planted.py"), "w", encoding="utf-8", newline="\n") as f:
            f.write("x\n")
        rc, out = run(d2)
        assert rc == 1 and "NON DICHIARATO  lib/zzz-planted.py" in out, f"sotto node_modules il file piantato non e' visto\n{out}"
        rc, out = run(d2, "--genera")
        n = json.load(open(os.path.join(d2, "manifest.json"), encoding="utf-8"))["counts"]["files"]
        assert rc == 0 and n == len(files) + 1, f"--genera sotto node_modules: {n} file, attesi {len(files) + 1}"
        print("check_manifest in una worktree: FILE .git ignorato in verifica e in --genera; file piantato ancora visto; "
              "cartelle escluse per nome esatto e per percorso dentro la suite")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
