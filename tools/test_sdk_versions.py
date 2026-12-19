#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The SDK runner stops when an installed SDK is not the pinned one (SPEC.md §5.4). Standard library only.

    python3 tools/test_sdk_versions.py

Until 2026-12-19 tools/run_sdk_adapters.py wrote VERSIONS into audit/sdk_results.json without reading what was
installed: with @x402/evm 2.34.0 installed it still confirmed a result file that says 2.31.0 (measured). Every
pinned package is planted missing, at another version, and in near spellings of its version; each must be named.
"""
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import venv
from unittest import mock

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(BASE, "tools"))
import run_sdk_adapters as R                                      # noqa: E402


def _copy(found):
    return {sdk: dict(v) for sdk, v in found.items()}


class Versions(unittest.TestCase):
    def test_pinned_environment_passes(self):
        self.assertEqual(R.version_problems(_copy(R.PINNED)), [])

    def test_every_package_every_wrong_value_is_named(self):
        casi = 0
        for sdk, pins in R.PINNED.items():
            for name, want in pins.items():
                major, rest = want.split(".", 1)
                for bad in (None, "", "v" + want, want + " ", " " + want, want + ".0", want + "-rc.1",
                            str(int(major) + 1) + "." + rest, want.upper() + "\n", 2, ["x"]):
                    found = _copy(R.PINNED)
                    found[sdk][name] = bad
                    p = R.version_problems(found)
                    self.assertEqual(len(p), 1, (sdk, name, bad, p))
                    self.assertIn(name, p[0])
                    casi += 1
                found = _copy(R.PINNED)
                del found[sdk][name]
                self.assertEqual(len(R.version_problems(found)), 1, (sdk, name, "absent"))
                casi += 1
            found = _copy(R.PINNED)
            del found[sdk]
            self.assertEqual(len(R.version_problems(found)), len(pins), (sdk, "environment absent"))
        self.assertGreater(casi, 60)

    def test_reader_on_planted_environments(self):
        with tempfile.TemporaryDirectory() as d:
            for name, ver in R.PINNED["typescript"].items():
                pdir = os.path.join(d, "node_modules", *name.split("/"))
                os.makedirs(pdir)
                with open(os.path.join(pdir, "package.json"), "w", encoding="utf-8", newline="\n") as fh:
                    json.dump({"name": name, "version": ver}, fh)
            # This interpreter has none of the pinned Python packages (the suite is stdlib only): all must be None.
            found = R.installed_versions(d, sys.executable)
            self.assertEqual(found["typescript"], R.PINNED["typescript"])
            self.assertEqual(found["python"], {n: None for n in R.PINNED["python"]})
            self.assertEqual(len(R.version_problems(found)), len(R.PINNED["python"]))
            evm = os.path.join(d, "node_modules", "@x402", "evm", "package.json")
            for planted in ('{"version": "2.31.0"}', '{"version": 2}', "[]", "not json", '{"name": "x"}'):
                with open(evm, "w", encoding="utf-8", newline="\n") as fh:
                    fh.write(planted)
                ts = R.installed_versions(d, sys.executable)["typescript"]
                self.assertNotEqual(ts["@x402/evm"], R.PINNED["typescript"]["@x402/evm"], planted)
            os.remove(evm)
            self.assertIsNone(R.installed_versions(d, sys.executable)["typescript"]["@x402/evm"])
            # An interpreter that does not start gives None, not an exception.
            self.assertEqual(R.installed_versions(d, os.path.join(d, "no-python"))["python"],
                             {n: None for n in R.PINNED["python"]})

    def test_python_reader_on_a_planted_venv(self):
        # A real interpreter (a venv of this Python, no pip) with the distribution metadata of the pins planted in it.
        with tempfile.TemporaryDirectory() as d:
            # symlinks as `python -m venv` does: a copied interpreter of a standalone build (uv, python-build-standalone)
            # does not find its standard library and exits 1 (measured 3.9, 3.10, 3.12, 3.13, 3.14); Windows copies.
            venv.EnvBuilder(with_pip=False, symlinks=os.name != "nt").create(d)
            py = os.path.join(d, "Scripts", "python.exe") if os.name == "nt" else os.path.join(d, "bin", "python")
            site = subprocess.run([py, "-I", "-c", "import sysconfig; print(sysconfig.get_paths()['purelib'])"],
                                  capture_output=True, text=True, check=True).stdout.strip()

            def plant(name, ver):
                for old in [x for x in os.listdir(site) if x.startswith(name.replace("-", "_") + "-")]:
                    shutil.rmtree(os.path.join(site, old))
                meta = os.path.join(site, f"{name.replace('-', '_')}-{ver}.dist-info")
                os.makedirs(meta)
                with open(os.path.join(meta, "METADATA"), "w", encoding="utf-8", newline="\n") as fh:
                    fh.write(f"Metadata-Version: 2.1\nName: {name}\nVersion: {ver}\n")

            for name, ver in R.PINNED["python"].items():
                plant(name, ver)
            self.assertEqual(R.installed_versions(d, py)["python"], R.PINNED["python"])
            for name, ver in R.PINNED["python"].items():
                plant(name, ver + ".1")
                p = R.version_problems({"typescript": R.PINNED["typescript"],
                                        "python": R.installed_versions(d, py)["python"]})
                self.assertEqual(len(p), 1, (name, p))
                self.assertIn(name, p[0])
                plant(name, ver)

    def test_runner_stops_before_any_adapter(self):
        with tempfile.TemporaryDirectory() as d:
            env = {"X402_TS_ENV": d, "X402_PY": os.path.join(d, "no-python")}
            out = io.StringIO()
            with mock.patch.dict(os.environ, env), mock.patch.object(R, "run_adapter") as ra, \
                    contextlib.redirect_stdout(out):
                rc = R.main([])
            self.assertEqual(rc, 1)
            self.assertIn("AMBIENTE DIVERSO DA QUELLO FISSATO", out.getvalue())
            self.assertIn("@x402/evm", out.getvalue())
            ra.assert_not_called()

    def test_versions_text_states_the_pins(self):
        for sdk, pins in R.PINNED.items():
            for name, want in pins.items():
                self.assertIn(f"{name} {want}", R.VERSIONS[sdk], (sdk, name))


if __name__ == "__main__":
    unittest.main()
