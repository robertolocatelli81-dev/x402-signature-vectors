#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run the vectors through the official x402 SDKs (SPEC.md §5) and compare their verdicts with the expected ones.

    X402_TS_ENV=<dir with node_modules/@x402/evm> X402_PY=<venv python with x402[evm]> \\
        python3 tools/run_sdk_adapters.py            # gate: exit 1 if any result differs from audit/sdk_results.json
        python3 tools/run_sdk_adapters.py --scrivi   # rewrite audit/sdk_results.json

Pinned SDKs: npm @x402/evm and @x402/core 2.34.0 (tags npm-@x402/evm@v2.34.0 and npm-@x402/core@v2.34.0, commit
6db240a of x402-foundation/x402) and PyPI x402 2.31.0 (tag pypi-x402@v2.31.0, commit 6db240a). The exact
environments: tools/adapters/typescript/package-lock.json and tools/adapters/python/requirements.txt. The runner
reads the versions installed in both and stops if one differs from PINNED (SPEC.md §5.4).

Every divergence must carry a classification in tools/sdk_divergences.py (SPEC.md §5.4), and every classification
must match a divergence that occurred: the list is closed in both directions.
"""
import json
import os
import subprocess
import sys

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(BASE, "tools"))
from check_schema import valida                                   # noqa: E402
sys.path.insert(0, BASE)
from verify import leggi_json_stretto                             # noqa: E402

SDKS = ("typescript", "python")
ENTRIES = ("typed-data", "facilitator-exact")
OUT = os.path.join(BASE, "audit", "sdk_results.json")
SCHEMA = json.load(open(os.path.join(BASE, "schema", "adapter-result.schema.json"), encoding="utf-8"))
VERSIONS = {"typescript": "@x402/evm 2.34.0 (npm, tag npm-@x402/evm@v2.34.0 = 6db240a), @x402/core 2.34.0, "
                          "viem 2.57.19",
            "python": "x402 2.31.0 (PyPI, tag pypi-x402@v2.31.0 = 6db240a), eth-account 0.14.0, eth-keys 0.8.0"}
# What VERSIONS states, as the runner checks it in the installed environments (SPEC.md §5.4).
PINNED = {"typescript": {"@x402/evm": "2.34.0", "@x402/core": "2.34.0", "viem": "2.57.19"},
          "python": {"x402": "2.31.0", "eth-account": "0.14.0", "eth-keys": "0.8.0"}}
_PY_PROBE = ("import importlib.metadata as m, json, sys\n"
             "def v(n):\n"
             "    try:\n"
             "        return m.version(n)\n"
             "    except Exception:\n"
             "        return None\n"
             "print(json.dumps({n: v(n) for n in sys.argv[1:]}))")


def installed_versions(ts_env, py):
    """The versions of the PINNED packages found in the two environments; None for a package not found."""
    found = {"typescript": {}, "python": {}}
    for name in PINNED["typescript"]:
        try:
            with open(os.path.join(ts_env, "node_modules", *name.split("/"), "package.json"), encoding="utf-8") as fh:
                ver = json.load(fh).get("version")
            found["typescript"][name] = ver if isinstance(ver, str) else None
        except (OSError, ValueError, AttributeError):
            found["typescript"][name] = None
    names = list(PINNED["python"])
    try:
        p = subprocess.run([py, "-I", "-c", _PY_PROBE, *names], capture_output=True, text=True, timeout=120,
                           env=adapter_env(PYTHONIOENCODING="utf-8"), encoding="utf-8")
        got = json.loads(p.stdout) if p.returncode == 0 else {}
    except (OSError, ValueError, subprocess.SubprocessError):
        got = {}
    for name in names:
        ver = got.get(name) if isinstance(got, dict) else None
        found["python"][name] = ver if isinstance(ver, str) else None
    return found


def version_problems(found):
    """One line per pinned package that is missing or not at the pinned version (exact string comparison)."""
    return [f"{sdk}: {name} installed {found.get(sdk, {}).get(name)!r}, pinned {want!r}"
            for sdk, pins in PINNED.items() for name, want in pins.items()
            if found.get(sdk, {}).get(name) != want]


def line_errors(obj):
    if not isinstance(obj, dict):
        return ["not an object"]
    return valida(obj, SCHEMA, "")


# The adapters run third-party code (the two SDKs and their dependencies): they get the variables a process needs to
# start and nothing else of this environment, which may hold tokens and keys (tools/test_secrets.py).
ENV_ADAPTER = ("PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "TMPDIR", "LANG", "LC_ALL")


def adapter_env(**extra):
    return {**{k: os.environ[k] for k in ENV_ADAPTER if k in os.environ}, **extra}


def run_adapter(sdk, entry, paths, ts_env=None, py=None):
    if sdk == "typescript":
        cmd = ["node", os.path.join(BASE, "tools", "adapters", "typescript", "adapter.mjs"), entry, *paths]
        env = adapter_env(X402_TS_ENV=ts_env or "")
    else:
        cmd = [py, "-I", os.path.join(BASE, "tools", "adapters", "python", "adapter.py"), entry, *paths]
        env = adapter_env(PYTHONIOENCODING="utf-8")
    p = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=1800, encoding="utf-8")
    lines = []
    for raw in p.stdout.splitlines():
        try:
            # SPEC.md §5.2: a line is one JSON object, read strictly (a repeated member or NaN is not an answer).
            lines.append(leggi_json_stretto(raw))
        except ValueError:
            lines.append({"unparsable": raw[:200]})
    return p.returncode, lines


def classify(line, exp):
    v, ev = line["verdict"], exp["verdict"]
    if v in ("not_applicable", "not_reached"):
        return v
    if v == "error" or v != ev:
        return "divergence"
    if v == "reject" and line["reject_reason"] is not None and line["reject_reason"] != exp.get("reject_reason"):
        return "reason_divergence"
    return "match"


def main(argv):
    ts_env, py = os.environ.get("X402_TS_ENV"), os.environ.get("X402_PY")
    if not ts_env or not py:
        print("X402_TS_ENV e X402_PY non impostati: nessun risultato (exit 2)")
        return 2
    wrong = version_problems(installed_versions(ts_env, py))
    if wrong:
        print("AMBIENTE DIVERSO DA QUELLO FISSATO: nessun risultato")
        for w in wrong:
            print("  " + w)
        return 1
    from sdk_divergences import CLASSIFICATION                  # noqa: E402
    vdir = os.path.join(BASE, "vectors")
    paths = [os.path.join(vdir, f) for f in sorted(os.listdir(vdir)) if f.endswith(".json")]
    expected = {}
    for p in paths:
        v = json.load(open(p, encoding="utf-8"))
        expected[v["id"]] = v["expected"]
    results, problems = [], []
    for sdk in SDKS:
        for entry in ENTRIES:
            rc, lines = run_adapter(sdk, entry, paths, ts_env=ts_env, py=py)
            if rc != 0 or len(lines) != len(paths):
                problems.append(f"{sdk}/{entry}: exit {rc}, {len(lines)} lines for {len(paths)} vectors")
                continue
            for line in lines:
                errs = line_errors(line)
                if errs:
                    problems.append(f"{sdk}/{entry}: line rejected: {errs[0]}")
                    continue
                exp = expected[line["id"]]
                if exp.get("reject_reason") == "json_ambiguous":
                    # SPEC.md §5.3: an object-input entry cannot see a repeated member; the adapter's reader chose one.
                    line = {**line, "verdict": "not_applicable", "reject_reason": None,
                            "detail": f"runner: entry takes a parsed object (adapter answered {line['verdict']})"}
                cat = classify(line, exp)
                rec = {**line, "expected": exp["verdict"], "expected_reason": exp.get("reject_reason"),
                       "category": cat}
                key = (sdk, entry, line["id"])
                if cat in ("divergence", "reason_divergence"):
                    if key not in CLASSIFICATION:
                        problems.append(f"divergence without classification: {key} -> {line['verdict']} "
                                        f"{line['sdk_reason']} {line['detail']}")
                    else:
                        rec["class"], rec["rule"] = CLASSIFICATION[key]
                results.append(rec)
    seen = {(r["sdk"], r["entry"], r["id"]) for r in results if r["category"] in ("divergence", "reason_divergence")}
    for key in sorted(set(CLASSIFICATION) - seen):
        problems.append(f"classification without a divergence: {key}")

    summary = {}
    for r in results:
        s = summary.setdefault(f"{r['sdk']}/{r['entry']}", {})
        s[r["category"]] = s.get(r["category"], 0) + 1
    print(f"{'sdk/entry':30s} " + " ".join(f"{c:>17s}" for c in
                                            ("match", "divergence", "reason_divergence", "not_applicable",
                                             "not_reached")))
    for k, s in summary.items():
        print(f"{k:30s} " + " ".join(f"{s.get(c, 0):>17d}" for c in
                                     ("match", "divergence", "reason_divergence", "not_applicable", "not_reached")))
    for r in results:
        if r.get("class"):
            print(f"  ({r['class']}) {r['sdk']}/{r['entry']} {r['id']}: expected {r['expected']}"
                  f"{'/' + r['expected_reason'] if r['expected_reason'] else ''}, got {r['verdict']} "
                  f"[{r['sdk_reason']}]")
    if problems:
        print("\nRISULTATI NON UTILIZZABILI:")
        for p in problems:
            print("  " + p)
        return 1
    data = {"sdk_versions": VERSIONS, "summary": summary, "results": results}
    if argv[:1] == ["--scrivi"]:
        with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(data, fh, indent=1, ensure_ascii=False)
            fh.write("\n")
        print("scritto", os.path.relpath(OUT, BASE))
        return 0
    if json.load(open(OUT, encoding="utf-8")) != json.loads(json.dumps(data, ensure_ascii=False)):
        print("RISULTATI DIVERSI DA audit/sdk_results.json")
        return 1
    print("audit/sdk_results.json coincide con l'esecuzione")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
