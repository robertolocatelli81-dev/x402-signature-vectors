#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The SDK runner stops when an installed SDK is not the pinned one (SPEC.md §5.4). Standard library only.

    python3 tools/test_sdk_versions.py

Until 2026-12-19 tools/run_sdk_adapters.py wrote VERSIONS into audit/sdk_results.json without reading what was
installed: with @x402/evm 2.34.0 installed it still confirmed a result file that says 2.31.0 (measured). Every
pinned package is planted missing, at another version, and in near spellings of its version; each must be named.
"""
import json
import os
import sys
import tempfile
import unittest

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

    def test_versions_text_states_the_pins(self):
        for sdk, pins in R.PINNED.items():
            for name, want in pins.items():
                self.assertIn(f"{name} {want}", R.VERSIONS[sdk], (sdk, name))


if __name__ == "__main__":
    unittest.main()
